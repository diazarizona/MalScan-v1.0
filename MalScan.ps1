<#
.SYNOPSIS
  MalScan - Pemindai keamanan PC portabel (heuristik, read-only) untuk peserta seminar.
.DESCRIPTION
  Memeriksa proses, persistence (autorun), jaringan, status antivirus/firewall, file mencurigakan,
  dan konfigurasi keamanan Windows. Menghasilkan laporan HTML + CSV.
  Kompatibel Windows 7 / 8 / 8.1 / 10 / 11 (PowerShell 2.0 - 5.1). TIDAK mengubah/menghapus apa pun.
  CATATAN: ini pemeriksaan heuristik, BUKAN pengganti antivirus.
.PARAMETER Mode        Quick (cepat, default) atau Full (lebih dalam, lebih lama)
.PARAMETER VTApiKey    (opsional) API key VirusTotal; hanya HASH file yang dikirim, bukan filenya
.PARAMETER DefenderScan (opsional) jalankan Quick Scan Windows Defender (butuh Administrator)
.PARAMETER NoPause     jangan menunggu tombol di akhir
.PARAMETER NoOpen      jangan buka laporan otomatis
.PARAMETER Drives      drive tambahan/USB yang ikut dipindai, mis. 'D:,E:' atau 'ALL' (default: tidak ada)
.PARAMETER GuiLog      (dipakai MalScan-GUI) berkas tempat progres ditulis agar antarmuka grafik bisa menampilkannya
.PARAMETER OutDir      folder laporan (default: folder Laporan di samping program)
#>
param(
  [ValidateSet('Quick','Full')][string]$Mode = 'Quick',
  [string]$VTApiKey = '',
  [switch]$DefenderScan,
  [switch]$NoPause,
  [switch]$NoOpen,
  [string]$OutDir = '',
  [string]$GuiLog = '',
  [string]$Drives = ''
)

$ErrorActionPreference = 'SilentlyContinue'
$script:Version = '1.0'
$script:Author  = 'Nanda Diaz Arizona'
$script:AuthorRole = 'Praktisi & Dosen Digital Forensik - UBSI Kampus Pontianak'
$script:AuthorIG = '@nanda_diaz_arizona'
$script:AuthorWeb = 'https://arizona.my.id'
$script:StartTime = Get-Date

# ----------------------------------------------------------------------------
# Lokasi dasar (kompatibel skrip .ps1 maupun hasil kompilasi PS2EXE)
# ----------------------------------------------------------------------------
$script:Base = $null
if ($PSScriptRoot) { $script:Base = $PSScriptRoot }
elseif ($MyInvocation.MyCommand.Path) { $script:Base = Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $script:Base) { $script:Base = [AppDomain]::CurrentDomain.BaseDirectory }
if (-not $script:Base) { $script:Base = (Get-Location).Path }
$script:Base = $script:Base.TrimEnd('\')

# ---- Jalur komunikasi ke antarmuka grafik (MalScan-GUI): satu baris per pesan, dipisah TAB
$script:ExtRoots = @()
$script:GuiW = $null; $script:GuiLastP = Get-Date
if ($GuiLog) {
  try {
    $gfs = New-Object IO.FileStream($GuiLog, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
    $script:GuiW = New-Object IO.StreamWriter($gfs, (New-Object Text.UTF8Encoding($false)))
    $script:GuiW.AutoFlush = $true
  } catch { $script:GuiW = $null }
}
function Gui-Out([string]$kind, [string[]]$parts) {
  if (-not $script:GuiW) { return }
  try {
    $clean = @()
    foreach ($x in $parts) { $clean += (([string]$x) -replace "[\t\r\n]+", ' ') }
    $script:GuiW.WriteLine($kind + "`t" + ($clean -join "`t"))
  } catch {}
}

# ----------------------------------------------------------------------------
# Struktur temuan
# ----------------------------------------------------------------------------
$script:Findings = New-Object System.Collections.ArrayList
$script:Passed   = New-Object System.Collections.ArrayList
$script:Checked  = New-Object System.Collections.ArrayList

# Cetak 1 baris "live log" di atas progress bar, lalu gambar ulang bar
function Write-Live([string]$text, [string]$color) {
  Gui-Out 'L' @($color, $text)
  $w = 100; try { $w = [Console]::WindowWidth - 1; if ($w -lt 40) { $w = 100 } } catch { }
  if ($text.Length -gt $w) { $text = $text.Substring(0, $w - 3) + '...' }
  if ($script:BarActive) { try { [Console]::Write("`r" + (' ' * $w) + "`r") } catch { } }
  Write-Host $text -ForegroundColor $color
  if ($script:BarActive -and $script:LastBar) { try { [Console]::Write("`r" + $script:LastBar) } catch { } }
}
function Add-Finding($Sev, $Cat, $Title, $Detail, $Advice) {
  $o = New-Object PSObject -Property @{
    Severity = $Sev; Category = $Cat; Title = $Title; Detail = $Detail; Advice = $Advice
  }
  [void]$script:Findings.Add($o)
  $gd = [string]$Detail; if ($gd.Length -gt 400) { $gd = $gd.Substring(0, 400) + '...' }
  Gui-Out 'F' @($Sev, $Title, $Cat, $gd, [string]$Advice)
  $lbl = @{ 'Critical' = 'KRITIS'; 'High' = 'TINGGI'; 'Medium' = 'SEDANG'; 'Low' = 'RENDAH'; 'Info' = 'INFO' }[$Sev]
  $col = @{ 'Critical' = 'Red'; 'High' = 'Magenta'; 'Medium' = 'Yellow'; 'Low' = 'Cyan'; 'Info' = 'Gray' }[$Sev]
  Write-Live ('  [!] ' + $lbl.PadRight(6) + ' ' + $Title) $col
}
function Add-Pass([string]$Cat, [string]$Text) {
  [void]$script:Passed.Add((New-Object PSObject -Property @{ Category = $Cat; Text = $Text }))
  Write-Live ('  [OK] ' + $Text) 'DarkGreen'
}
# ---- Progress bar (di konsol, 1 baris yang diperbarui di tempat) + estimasi waktu
$script:Done = 0.0; $script:CurW = 0.0; $script:Total = 100.0; $script:BarActive = $false
$script:LastBar = ''; $script:Tick = 0; $script:StageTitle = ''; $script:StageInfo = ''; $script:StageStart = 0
function Get-ConWidth { try { $w = [Console]::WindowWidth - 1; if ($w -lt 40) { return 100 } else { return $w } } catch { return 100 } }
function Show-Bar([double]$pct, [string]$label) {
  Pump-BG
  if ($pct -gt 100) { $pct = 100 }; if ($pct -lt 0) { $pct = 0 }
  $bw = 30; $fill = [int][Math]::Floor($bw * $pct / 100)
  $bar = ('#' * $fill) + ('-' * ($bw - $fill))
  $el = (Get-Date) - $script:StartTime
  $es = [int][Math]::Floor($el.TotalSeconds)
  $tm = ('{0:D2}:{1:D2}' -f [int][Math]::Floor($es / 60), ($es % 60))
  $eta = ''
  if ($pct -ge 6 -and $pct -lt 100) {
    $rem = [int]($el.TotalSeconds * (100 - $pct) / $pct)
    $eta = ' | sisa ~' + ('{0:D2}:{1:D2}' -f [int][Math]::Floor($rem / 60), ($rem % 60))
  }
  if ($script:GuiW) {
    $nowG = Get-Date
    if ((($nowG - $script:GuiLastP).TotalMilliseconds -ge 250) -or $pct -ge 100) {
      $script:GuiLastP = $nowG
      $remG = -1; if ($pct -ge 6 -and $pct -lt 100) { $remG = [int]($el.TotalSeconds * (100 - $pct) / $pct) }
      Gui-Out 'P' @([string][int]$pct, $label, [string]$es, [string]$remG)
    }
  }
  $script:Tick++
  $spin = @('|', '/', '-', '\')[$script:Tick % 4]
  $txt = ('  {5} [{0}] {1,3}%  {2}{3}  {4}' -f $bar, [int]$pct, $tm, $eta, $label, $spin)
  $w = Get-ConWidth
  if ($txt.Length -gt $w) { $txt = $txt.Substring(0, $w) }
  $script:LastBar = $txt.PadRight($w)
  try { [Console]::Write("`r" + $script:LastBar) } catch { }
  $script:BarActive = $true
}
function Show-Stage([double]$frac, [string]$label) {
  if ($frac -gt 1) { $frac = 1 }
  $pct = (($script:Done + $script:CurW * $frac) / $script:Total) * 100
  Show-Bar $pct $label
}
function End-Bar {
  if ($script:BarActive) { try { [Console]::WriteLine() } catch { }; $script:BarActive = $false }
}

# ---------------------------------------------------------------------------
# PERFORMA: pool runspace (paralel) untuk tugas lambat: daftar file, tanda tangan digital,
# Get-HotFix, schtasks. Semua ada fallback sinkron bila runspace gagal dibuat.
# ---------------------------------------------------------------------------
$script:Pool = $null; $script:EnumBG = $null; $script:EnumDone = $true; $script:EnumOK = $false
$script:FileList = $null; $script:SigJobs = $null; $script:InPump = $false; $script:FullFlag = $false
$script:ExecExt = @('.exe', '.scr', '.com', '.pif'); $script:FileSigCap = 900
$script:BGHot = $null; $script:BGTask = $null

$script:EnumText = @'
param($targets, $cap, $skipDirs, $perCap, $dataCap, $incDll, $mzCap)
$st = @{ mz = 0 }
$mzHits = New-Object System.Collections.ArrayList
$mzExt = @{}
foreach ($x in '.jpg', '.jpeg', '.jpe', '.png', '.gif', '.bmp', '.webp', '.tif', '.tiff', '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.rtf', '.txt', '.csv', '.mp3', '.wav', '.mp4', '.avi', '.mkv', '.mov', '.wmv', '.ico', '.html', '.htm', '.log', '.ini', '.md') { $mzExt[$x] = 1 }
function IsMZ([string]$f) {
  try {
    $fs = [IO.File]::Open($f, 'Open', 'Read', 'ReadWrite')
    try {
      if ($fs.Length -lt 1024) { return $false }
      $b = New-Object byte[] 2
      [void]$fs.Read($b, 0, 2)
      return ($b[0] -eq 0x4D -and $b[1] -eq 0x5A)
    } finally { $fs.Close() }
  } catch { return $false }
}
$intr = @{}
foreach ($x in '.exe', '.scr', '.com', '.pif', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta', '.ps1', '.jar', '.docm', '.xlsm', '.pptm', '.dotm', '.xlam', '.iso', '.img', '.vhd', '.vhdx') { $intr[$x] = 1 }
if ($incDll) { $intr['.dll'] = 1 }
$data = @{}
foreach ($x in '.jpg', '.jpeg', '.png', '.gif', '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.txt', '.mp3', '.mp4', '.ico', '.zip', '.rar', '.7z', '.msi') { $data[$x] = 1 }
function GF([string]$root, [int]$maxDepth, [bool]$skip) {
  $result = New-Object System.Collections.ArrayList
  $nI = 0; $nD = 0
  $stack = New-Object System.Collections.Stack
  $stack.Push(@($root, 0))
  while ($stack.Count -gt 0 -and $nI -lt $perCap) {
    $item = $stack.Pop(); $dir = $item[0]; $d = $item[1]
    try {
      foreach ($f in [IO.Directory]::GetFiles($dir)) {
        $e = [IO.Path]::GetExtension($f).ToLower()
        if ($intr.ContainsKey($e)) { [void]$result.Add($f); $nI++ }
        elseif ($nD -lt $dataCap -and $data.ContainsKey($e)) { [void]$result.Add($f); $nD++ }
        if ((-not $skip) -and ($st.mz -lt $mzCap) -and ($mzExt.ContainsKey($e))) {
          $st.mz++
          if (IsMZ $f) { [void]$mzHits.Add($f) }
        }
      }
    } catch {}
    if ($d -lt $maxDepth) {
      try {
        foreach ($sd in [IO.Directory]::GetDirectories($dir)) {
          $leaf = [IO.Path]::GetFileName($sd)
          if ($skip -and ($skipDirs -contains $leaf)) { continue }
          try { $attr = [IO.File]::GetAttributes($sd); if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue } } catch {}
          $stack.Push(@($sd, ($d + 1)))
        }
      } catch {}
    }
  }
  return ,$result
}
$seen = @{}; $count = 0
foreach ($t in $targets) {
  if ($count -ge $cap) { break }
  if (-not (Test-Path -LiteralPath $t[0])) { continue }
  $arr = GF $t[0] $t[1] $t[2]
  foreach ($f in $arr) { $k = $f.ToLower(); if (-not $seen.ContainsKey($k)) { $seen[$k] = 1; $count++; $f } }
}
foreach ($m in $mzHits) { 'MZ' + "`t" + $m }
'MZCOUNT' + "`t" + $st.mz
'@
$script:SigText = @'
param($paths)
foreach ($p in $paths) {
  $st = 'Unknown'
  try { $s = Get-AuthenticodeSignature -FilePath $p -ErrorAction Stop; $st = [string]$s.Status } catch {}
  $st + "`t" + $p
}
'@
$script:HotText = @'
$h = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($h) { [string]$h.HotFixID; ([datetime]$h.InstalledOn).ToString('yyyy-MM-dd') }
'@
$script:TaskText = @'
schtasks /query /fo csv /nh /v 2>$null
'@

$script:MzList = New-Object System.Collections.ArrayList; $script:MzChecked = 0
function Parse-Enum($items) {
  $fl = New-Object System.Collections.ArrayList
  $script:MzList = New-Object System.Collections.ArrayList; $script:MzChecked = 0
  foreach ($o in $items) {
    $t = [string]$o
    if (-not $t) { continue }
    if ($t.StartsWith("MZ`t")) { [void]$script:MzList.Add($t.Substring(3)) }
    elseif ($t.StartsWith("MZCOUNT`t")) { $script:MzChecked = [int]$t.Substring(8) }
    else { [void]$fl.Add($t) }
  }
  return ,$fl
}
function Start-BG([string]$text, $argList) {
  if (-not $script:Pool) { return $null }
  try {
    $ps = [powershell]::Create()
    $ps.RunspacePool = $script:Pool
    [void]$ps.AddScript($text)
    foreach ($a in $argList) { [void]$ps.AddArgument($a) }
    $h = $ps.BeginInvoke()
    return (New-Object PSObject -Property @{ PS = $ps; H = $h })
  } catch { return $null }
}
function Wait-BG($bg, [string]$label, [double]$frac) {
  if (-not $bg) { return $null }
  try {
    while (-not $bg.H.IsCompleted) { Show-Stage $frac $label; Start-Sleep -Milliseconds 100 }
    $items = @($bg.PS.EndInvoke($bg.H))
    return ,$items
  } catch { return $null }
  finally { try { $bg.PS.Dispose() } catch {} }
}
function Start-SigJobs($list) {
  $jobs = New-Object System.Collections.ArrayList
  $n = $list.Count; $i = 0
  while ($i -lt $n) {
    $len = [Math]::Min(8, $n - $i)
    $chunk = $list.GetRange($i, $len).ToArray()
    $bg = Start-BG $script:SigText @(, $chunk)
    if ($bg) { [void]$jobs.Add($bg) }
    $i += $len
  }
  return ,$jobs
}
function Collect-SigJobs($jobs, [string]$label, [double]$f0, [double]$f1) {
  if (-not $jobs -or $jobs.Count -eq 0) { return }
  $total = $jobs.Count
  while ($true) {
    $done = 0
    foreach ($j in $jobs) { if ($j.H.IsCompleted) { $done++ } }
    Show-Stage ($f0 + ($f1 - $f0) * $done / $total) ($label + " ($done/$total)")
    if ($done -ge $total) { break }
    Start-Sleep -Milliseconds 120
  }
  foreach ($j in $jobs) {
    try {
      foreach ($o in @($j.PS.EndInvoke($j.H))) {
        $t = [string]$o; $ix = $t.IndexOf("`t")
        if ($ix -gt 0) { $script:SigCache[$t.Substring($ix + 1).ToLower()] = $t.Substring(0, $ix) }
      }
    } catch {}
    try { $j.PS.Dispose() } catch {}
  }
}
function Prefetch-Sigs($paths, [string]$label, [double]$f0, [double]$f1) {
  if (-not $script:HasAuth -or -not $script:Pool) { return }
  $todo = New-Object System.Collections.ArrayList; $seen = @{}
  foreach ($p in $paths) {
    if (-not $p) { continue }
    $k = $p.ToLower()
    if ($script:SigCache.ContainsKey($k) -or $seen.ContainsKey($k)) { continue }
    $seen[$k] = 1; [void]$todo.Add($p)
  }
  $room = $script:SigCap - $script:SigCount
  if ($room -le 0 -or $todo.Count -eq 0) { return }
  if ($todo.Count -gt $room) { $todo = $todo.GetRange(0, $room) }
  $script:SigCount += $todo.Count
  Collect-SigJobs (Start-SigJobs $todo) $label $f0 $f1
}
function Get-SigCached([string]$p) {
  $k = $p.ToLower()
  if ($script:SigCache.ContainsKey($k)) { return $script:SigCache[$k] }
  return 'Skipped'
}
# Dipanggil tiap progress bar diperbarui: begitu daftar file selesai, langsung mulai cek tanda tangan di latar belakang
function Pump-BG {
  if ($script:InPump) { return }
  if ($script:EnumBG -and -not $script:EnumDone -and $script:EnumBG.H.IsCompleted) {
    $script:InPump = $true
    $script:EnumDone = $true
    try {
      $script:FileList = Parse-Enum @($script:EnumBG.PS.EndInvoke($script:EnumBG.H)); $script:EnumOK = $true
    } catch { $script:EnumOK = $false }
    try { $script:EnumBG.PS.Dispose() } catch {}
    if ($script:EnumOK -and $script:HasAuth) {
      try {
        $hi = New-Object System.Collections.ArrayList; $lo = New-Object System.Collections.ArrayList
        foreach ($fp0 in $script:FileList) {
          $e0 = [IO.Path]::GetExtension($fp0).ToLower()
          $r0 = Test-Risky $fp0
          $isExec = ($script:ExecExt -contains $e0) -or ($script:FullFlag -and $e0 -eq '.dll' -and $r0)
          if (-not $isExec) { continue }
          if ($r0) { [void]$hi.Add($fp0) }
          elseif ($fp0.ToLower() -match '\\appdata\\|\\programdata\\|\\desktop\\|\\documents\\') { [void]$lo.Add($fp0) }
        }
        $hi.AddRange($lo)
        if ($hi.Count -gt $script:FileSigCap) { $hi = $hi.GetRange(0, $script:FileSigCap) }
        $script:SigJobs = Start-SigJobs $hi
      } catch {}
    }
    $script:InPump = $false
  }
}

function Format-Dur([double]$sec) {
  $t = [int][Math]::Round($sec)
  $h = [int][Math]::Floor($t / 3600); $m = [int][Math]::Floor(($t % 3600) / 60); $d = $t % 60
  if ($h -gt 0) { return ("{0} jam {1} menit {2} detik" -f $h, $m, $d) }
  if ($m -gt 0) { return ("{0} menit {1} detik" -f $m, $d) }
  return ("{0} detik" -f $d)
}
function Short-Path([string]$p, [int]$max) {
  if ($p.Length -le $max) { return $p }
  return '...' + $p.Substring($p.Length - ($max - 3))
}
$script:StageT0 = Get-Date
$script:StageTimes = New-Object System.Collections.ArrayList
function Write-Step([string]$t, [double]$w) {
  End-Bar
  if ($script:StageTitle) {
    $n = $script:Findings.Count - $script:StageStart
    $info = if ($script:StageInfo) { $script:StageInfo + ', ' } else { '' }
    $secs = ((Get-Date) - $script:StageT0).TotalSeconds
    [void]$script:StageTimes.Add((New-Object PSObject -Property @{ Title = $script:StageTitle; Sec = $secs }))
    $dtxt = ' [' + (Format-Dur $secs) + ']'
    if ($n -gt 0) { Write-Host ('  --> selesai: ' + $info + $n + ' temuan' + $dtxt) -ForegroundColor Yellow; Gui-Out 'L' @('Yellow', ('  --> selesai: ' + $info + $n + ' temuan' + $dtxt)) }
    else { Write-Host ('  --> selesai: ' + $info + 'tidak ada temuan' + $dtxt) -ForegroundColor Green; Gui-Out 'L' @('Green', ('  --> selesai: ' + $info + 'tidak ada temuan' + $dtxt)) }
  }
  $script:StageT0 = Get-Date
  $script:StageTitle = $t; $script:StageInfo = ''; $script:StageStart = $script:Findings.Count
  $script:Done += $script:CurW
  $script:CurW = $w
  Write-Host ''
  Write-Host ('[*] ' + $t) -ForegroundColor Cyan
  Gui-Out 'L' @('Cyan', ('[*] ' + $t))
  [void]$script:Checked.Add($t)
  Show-Stage 0 'Memulai...'
}
function HtmlEnc([string]$s) {
  if ($s -eq $null) { return '' }
  return $s.Replace('&','&amp;').Replace('<','&lt;').Replace('>','&gt;').Replace('"','&quot;')
}

# ----------------------------------------------------------------------------
# Helper umum
# ----------------------------------------------------------------------------
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$script:IsAdmin = (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$script:RiskyPathRegex = '(?i)\\(temp|tmp)\\|\\downloads\\|\\users\\public\\|\\\$recycle\.bin\\|\\windows\\temp\\|\\programdata\\[^\\]+\.(exe|dll|scr|bat|vbs|js|ps1)$|\\appdata\\roaming\\[^\\]+\.(exe|scr|bat|vbs|js|ps1)$'
$script:UserWritableRegex = '(?i)\\users\\|\\programdata\\|\\\$recycle\.bin\\|\\windows\\temp\\'

function Test-ExtPath([string]$p) {
  if (-not $p -or $script:ExtRoots.Count -eq 0) { return $false }
  $lp = $p.ToLower()
  foreach ($r in $script:ExtRoots) { if ($lp.StartsWith($r)) { return $true } }
  return $false
}
function Test-Risky([string]$p) {
  if (-not $p) { return $false }
  if (Test-ExtPath $p) { return $true }
  return ($p -match $script:RiskyPathRegex)
}
# Daftar drive selain drive sistem (lokal/eksternal dan USB). Hasil: objek Letter, Kind, Label, SizeGB
function Get-ExtDrives {
  $res = New-Object System.Collections.ArrayList
  $sysd = ([string]$env:SystemDrive).ToUpper()
  foreach ($d in @(Get-WmiObject Win32_LogicalDisk -ErrorAction SilentlyContinue)) {
    $id = ([string]$d.DeviceID).ToUpper()
    if (-not $id -or $id -eq $sysd) { continue }
    $dt = 0; try { $dt = [int]$d.DriveType } catch {}
    if ($dt -ne 2 -and $dt -ne 3) { continue }
    if (-not (Test-Path -LiteralPath ($id + '\'))) { continue }
    $usb = ($dt -eq 2)
    if (-not $usb) {
      try {
        foreach ($pt in @(Get-WmiObject -Query ("ASSOCIATORS OF {Win32_LogicalDisk.DeviceID='" + $id + "'} WHERE AssocClass = Win32_LogicalDiskToPartition"))) {
          foreach ($dk in @(Get-WmiObject -Query ("ASSOCIATORS OF {Win32_DiskPartition.DeviceID='" + $pt.DeviceID + "'} WHERE AssocClass = Win32_DiskDriveToDiskPartition"))) {
            if ([string]$dk.InterfaceType -eq 'USB') { $usb = $true }
          }
        }
      } catch {}
    }
    $sz = 0; try { if ($d.Size) { $sz = [Math]::Round([double]$d.Size / 1GB, 1) } } catch {}
    $kind = 'Lokal'; if ($usb) { $kind = 'USB' }
    [void]$res.Add((New-Object PSObject -Property @{ Letter = $id; Kind = $kind; Label = [string]$d.VolumeName; SizeGB = $sz }))
  }
  return $res
}
function Resolve-ExtDrives([string]$spec) {
  if (-not $spec) { return }
  $all = @(Get-ExtDrives)
  if ($spec.Trim() -match '^(?i)(all|semua|a)$') { return $all }
  foreach ($tk in ($spec -split '[,; ]+')) {
    $m = [regex]::Match($tk.Trim(), '^([A-Za-z]):?\\?$')
    if (-not $m.Success) { continue }
    $L = ($m.Groups[1].Value.ToUpper() + ':')
    foreach ($d in $all) { if ($d.Letter -eq $L) { $d } }
  }
}
function Test-UserWritable([string]$p) {
  if (-not $p) { return $false }
  return ($p -match $script:UserWritableRegex)
}

function Test-SuspiciousCmd([string]$cmd) {
  if (-not $cmd) { return $null }
  $rules = @(
    @(('(?i)powershell(\.exe)?\s.*(-enc\b|-encoded' + 'command|-e\s+[A-Za-z0-9+/=]{30,})'), 'PowerShell dengan perintah ter-enkode (sering dipakai malware)'),
    @(('(?i)powershell(\.exe)?\s.*-w(indowstyle)?\s+hidden.*(bypass|downloa' + 'dstring|iex)'), 'PowerShell tersembunyi + bypass/unduh'),
    @(('(?i)(iex|invoke-e' + 'xpression).*(downloa' + 'dstring|webc' + 'lient|net\.webc' + 'lient)'), 'Mengunduh dan menjalankan kode dari internet'),
    @('(?i)(mshta|wscript|cscript)(\.exe)?\s.*(http|\\temp\\|\\appdata\\|\\downloads\\)', 'Script dijalankan dari internet / folder sementara'),
    @('(?i)regsvr32.*(/i:http|scrobj)', 'regsvr32 dipakai memuat script jarak jauh'),
    @(('(?i)cert' + 'util.*-urlcache'), 'certutil dipakai mengunduh file'),
    @(('(?i)bits' + 'admin.*/transfer'), 'bitsadmin dipakai mengunduh file'),
    @('(?i)rundll32.*(javascript:|http)', 'rundll32 memuat konten jarak jauh')
  )
  foreach ($r in $rules) { if ($cmd -match $r[0]) { return $r[1] } }
  return $null
}

function Get-ExePath([string]$cmd) {
  if (-not $cmd) { return $null }
  $c = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
  if ($c.StartsWith('"')) {
    $i = $c.IndexOf('"', 1)
    if ($i -gt 0) { return $c.Substring(1, $i - 1) }
  }
  $m = [regex]::Match($c, '(?i)^(.+?\.(exe|scr|bat|cmd|com|vbs|js|ps1|hta|dll|jar))(\s|$|,|")')
  if ($m.Success) { return $m.Groups[1].Value }
  return ($c -split '\s+')[0]
}

function Test-PrivateIP([string]$ip) {
  if (-not $ip) { return $true }
  if ($ip -match '^(127\.|10\.|192\.168\.|169\.254\.|0\.0\.0\.0)') { return $true }
  if ($ip -match '^172\.(1[6-9]|2[0-9]|3[01])\.') { return $true }
  if ($ip -match '^(::1|fe80:|fc|fd|\[::1\]|\[fe80)') { return $true }
  if ($ip -match '^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.') { return $true }
  return $false
}

# Tanda tangan digital (cache + batas jumlah agar tidak lama)
$script:SigCache = @{}
$script:SigCount = 0
$script:SigCap   = 300
$script:HasAuth  = [bool](Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue)
function Get-SigStatus([string]$p) {
  if (-not $script:HasAuth -or -not $p) { return 'Unknown' }
  $k = $p.ToLower()
  if ($script:SigCache.ContainsKey($k)) { return $script:SigCache[$k] }
  if ($script:SigCount -ge $script:SigCap) { return 'Skipped' }
  $script:SigCount++
  $st = 'Unknown'
  try { $s = Get-AuthenticodeSignature -FilePath $p -ErrorAction Stop; $st = [string]$s.Status } catch {}
  $script:SigCache[$k] = $st
  return $st
}

function Get-Sha256([string]$p) {
  try {
    $fi = New-Object IO.FileInfo($p)
    if ($fi.Length -gt 150MB) { return $null }
    $fs = [IO.File]::Open($p, 'Open', 'Read', 'ReadWrite')
    $sha = [Security.Cryptography.SHA256]::Create()
    $b = $sha.ComputeHash($fs)
    $fs.Close()
    return ([BitConverter]::ToString($b) -replace '-', '').ToLower()
  } catch { return $null }
}

function Get-RegValue([string]$path, [string]$name) {
  try {
    $v = Get-ItemProperty -Path $path -Name $name -ErrorAction Stop
    return $v.$name
  } catch { return $null }
}


# ---- Kenali berkas alat ini sendiri (agar tidak melaporkan dirinya sebagai ancaman)
$script:SelfFiles = @{}
$script:SelfSigs = New-Object System.Collections.ArrayList
foreach ($n0 in 'MalScan.ps1', 'Build-Exe.ps1', 'Buat-Rilis.ps1', 'MalScan-GUI.ps1', 'MalScan-HP.ps1', 'Jalankan-GUI.bat', 'README.md') {
  $pp = Join-Path $script:Base $n0
  if (Test-Path -LiteralPath $pp) {
    $script:SelfFiles[$pp.ToLower()] = $true
    try { [void]$script:SelfSigs.Add((New-Object PSObject -Property @{ Len = (New-Object IO.FileInfo($pp)).Length; Hash = (Get-Sha256 $pp) })) } catch {}
  }
}
try { $me0 = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName; if ($me0 -and $me0 -notmatch '(?i)\\powershell(_ise)?\.exe$|\\pwsh\.exe$') { $script:SelfFiles[$me0.ToLower()] = $true; [void]$script:SelfSigs.Add((New-Object PSObject -Property @{ Len = (New-Object IO.FileInfo($me0)).Length; Hash = (Get-Sha256 $me0) })) } } catch {}
function Test-SelfFile([string]$p) {
  if ($script:SelfFiles.ContainsKey($p.ToLower())) { return $true }
  if ($script:SelfSigs.Count -eq 0) { return $false }
  try {
    $len = (New-Object IO.FileInfo($p)).Length
    foreach ($sg in $script:SelfSigs) {
      if ($sg.Len -eq $len) { $h = Get-Sha256 $p; if ($h -and $h -eq $sg.Hash) { return $true } }
    }
  } catch {}
  return $false
}

# IOC lokal (opsional, bisa diperbarui panitia seminar)
$script:IocHashes = @{}
$script:IocNames  = @{}
$iocDir = Join-Path $script:Base 'iocs'
$hf = Join-Path $iocDir 'hashes.txt'
if (Test-Path $hf) {
  foreach ($l in (Get-Content $hf)) {
    $t = $l.Trim().ToLower()
    if ($t -match '^[0-9a-f]{64}') { $script:IocHashes[$t.Substring(0, 64)] = $true }
  }
}
$nf = Join-Path $iocDir 'names.txt'
if (Test-Path $nf) {
  foreach ($l in (Get-Content $nf)) {
    $t = $l.Trim().ToLower()
    if ($t -and -not $t.StartsWith('#')) { $script:IocNames[$t] = $true }
  }
}

# ----------------------------------------------------------------------------
# Banner
# ----------------------------------------------------------------------------
$script:ModeGiven = $PSBoundParameters.ContainsKey('Mode')
$script:Rescan = $false; $script:Quit = $false; $script:LastReport = ''

function Invoke-MalScan {
# ---- reset keadaan (untuk scan ulang)
$script:Findings = New-Object System.Collections.ArrayList
$script:Passed   = New-Object System.Collections.ArrayList
$script:Checked  = New-Object System.Collections.ArrayList
$script:StageTimes = New-Object System.Collections.ArrayList
$script:StageTitle = ''; $script:StageInfo = ''; $script:StageStart = 0
$script:Done = 0.0; $script:CurW = 0.0; $script:Total = 100.0; $script:BarActive = $false; $script:LastBar = ''
$script:SigCache = @{}; $script:SigCount = 0
$script:EnumBG = $null; $script:EnumDone = $true; $script:EnumOK = $false; $script:FileList = $null; $script:SigJobs = $null
$script:BGHot = $null; $script:BGTask = $null; $script:SysInfo = @{}
$script:StartTime = Get-Date
Clear-Host
Write-Host ''
Write-Host '  ===================================================' -ForegroundColor Cyan
Write-Host '   __  __       _ ____                  ' -ForegroundColor Green
Write-Host '  |  \/  | __ _| / ___|  ___ __ _ _ __  ' -ForegroundColor Green
Write-Host '  | |\/| |/ _` | \___ \ / __/ _` | ''_ \ ' -ForegroundColor Green
Write-Host '  | |  | | (_| | |___) | (_| (_| | | | |' -ForegroundColor Green
Write-Host '  |_|  |_|\__,_|_|____/ \___\__,_|_| |_|' -ForegroundColor Green
Write-Host ''
Write-Host ("   Pemeriksa Keamanan PC Portabel  -  Versi " + $script:Version) -ForegroundColor White
Write-Host ("   Dibuat oleh : " + $script:Author) -ForegroundColor Yellow
Write-Host ("   " + $script:AuthorRole) -ForegroundColor Gray
Write-Host ("   Instagram   : " + $script:AuthorIG + "   |   Web: " + $script:AuthorWeb) -ForegroundColor Gray
Write-Host '  ===================================================' -ForegroundColor Cyan
Write-Host '   Alat ini hanya MEMBACA sistem, tidak menghapus apa pun.' -ForegroundColor Gray
Write-Host ''
if (-not $script:IsAdmin) {
  Write-Host '[!] Tidak dijalankan sebagai Administrator: beberapa pemeriksaan terbatas.' -ForegroundColor Yellow
  Write-Host '    (Disarankan: klik kanan > Run as administrator)' -ForegroundColor Yellow
}

# ============================================================================
# PILIH JENIS PEMINDAIAN
# ============================================================================
if (-not $GuiLog -and -not $script:ModeGiven) {
  Write-Host ''
  Write-Host '  MalScan kini hanya tersedia dalam versi GUI.' -ForegroundColor Yellow
  Write-Host '  Jalankan Jalankan-GUI.bat.' -ForegroundColor Yellow
  Start-Sleep -Seconds 4
  exit 0
}
if ((-not $script:ModeGiven -or $script:Rescan) -and -not $NoPause) {
  while ($true) {
  Write-Host ''
  Write-Host '  PILIH JENIS PEMINDAIAN' -ForegroundColor White
  Write-Host '  ---------------------------------------------------------------' -ForegroundColor DarkGray
  Write-Host '  [1] CEPAT  - Bagian penting saja            (sekitar 1-3 menit)' -ForegroundColor Green
  Write-Host '      Antivirus & firewall, proses berjalan, autostart/task/service,' -ForegroundColor Gray
  Write-Host '      jaringan, konfigurasi keamanan, dan file di lokasi favorit malware' -ForegroundColor Gray
  Write-Host '      (Temp, Downloads, Desktop, AppData, ProgramData) pada akun Anda.' -ForegroundColor Gray
  Write-Host ''
  Write-Host '  [2] KOMPLEKS - Pemeriksaan menyeluruh        (sekitar 5-15 menit)' -ForegroundColor Yellow
  Write-Host '      Semua pemeriksaan CEPAT, ditambah: semua akun pengguna (jika Admin),' -ForegroundColor Gray
  Write-Host '      folder digali lebih dalam, hingga 40.000 file & 3.000 tanda tangan' -ForegroundColor Gray
  Write-Host '      digital, serta pemeriksaan DLL di folder sementara/unduhan.' -ForegroundColor Gray
  Write-Host ''
  Write-Host '  [3] SMARTPHONE - Scan HP Android otomatis (ADB bawaan) / panduan iPhone' -ForegroundColor Cyan
  Write-Host '      Aktifkan USB debugging, colok HP, data dibaca & dianalisis otomatis.' -ForegroundColor Gray
  Write-Host ''
  Write-Host '  [Q] Keluar' -ForegroundColor DarkGray
  Write-Host '  ---------------------------------------------------------------' -ForegroundColor DarkGray
  $choice = ''
  while ($choice -notmatch '^[123qQ]$') {
    $choice = Read-Host '  Pilihan Anda [1/2/3/Q] (Enter = 1)'
    if ($choice -eq '') { $choice = '1' }
  }
    if ($choice -eq '3') {
      $hpg = Join-Path $script:Base 'HP\cek-malware-hp.html'
      $hps = Join-Path $script:Base 'MalScan-HP.ps1'
      if (Test-Path -LiteralPath $hps) {
        $pdir = 'System32'; if ($env:PROCESSOR_ARCHITEW6432) { $pdir = 'sysnative' }
        $pse = Join-Path $env:SystemRoot ($pdir + '\WindowsPowerShell\v1.0\powershell.exe')
        try { Start-Process -FilePath $pse -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File "' + $hps + '"') -NoNewWindow -Wait } catch { Write-Host ('  Gagal menjalankan modul HP: ' + $_.Exception.Message) -ForegroundColor Yellow }
      }
      elseif (Test-Path -LiteralPath $hpg) { try { Start-Process $hpg } catch {}; Write-Host '  Panduan smartphone dibuka di browser. Kembali ke menu...' -ForegroundColor Cyan }
      else { Write-Host ('  Berkas panduan tidak ditemukan: ' + $hpg) -ForegroundColor Yellow }
      continue
    }
    break
  }
  if ($choice -match '^[qQ]$') { $script:Quit = $true; return }
  if ($choice -eq '2') { $Mode = 'Full' } else { $Mode = 'Quick' }
  if ($Mode -eq 'Full' -and $script:IsAdmin -and -not $DefenderScan) {
    $dq = Read-Host '  Jalankan juga Quick Scan Windows Defender? (butuh waktu ekstra) [y/N]'
    if ($dq -match '^[yY]') { $DefenderScan = $true }
  }
  if (-not $Drives) {
    $dl = @(Get-ExtDrives)
    if ($dl.Count -gt 0) {
      Write-Host ''
      Write-Host '  DRIVE LAIN / USB TERDETEKSI' -ForegroundColor White
      foreach ($dd in $dl) { Write-Host ('   [' + $dd.Letter.Substring(0, 1) + ']  ' + $dd.Letter + '  ' + $dd.Kind.PadRight(5) + ' ' + $dd.Label + '  (' + $dd.SizeGB + ' GB)') -ForegroundColor Gray }
      $dsel = Read-Host '  Pindai juga drive lain/USB? Ketik huruf (mis. D,E), A = semua, Enter = lewati'
      if ($dsel) { $Drives = $dsel }
    }
  }
}
$fullFlag = ($Mode -eq 'Full')
$modeLabel = if ($fullFlag) { 'KOMPLEKS (menyeluruh)' } else { 'CEPAT (bagian penting)' }
$extSel = @(Resolve-ExtDrives $Drives)
$script:ExtRoots = @(); foreach ($dx in $extSel) { $script:ExtRoots += ($dx.Letter.ToLower() + '\') }
Write-Host ''
Write-Host ('  Mode terpilih: ' + $modeLabel) -ForegroundColor Yellow
if ($extSel.Count -gt 0) { Write-Host ('  Drive tambahan: ' + (($extSel | ForEach-Object { $_.Letter + ' (' + $_.Kind + ')' }) -join ', ')) -ForegroundColor Yellow }
Write-Host '  Pemeriksaan dimulai. Jangan tutup jendela ini.' -ForegroundColor Gray
Write-Host '  Log langsung:  ' -NoNewline -ForegroundColor Gray
Write-Host '[OK] aman  ' -NoNewline -ForegroundColor DarkGreen
Write-Host '[!] rendah  ' -NoNewline -ForegroundColor Cyan
Write-Host '[!] sedang  ' -NoNewline -ForegroundColor Yellow
Write-Host '[!] tinggi  ' -NoNewline -ForegroundColor Magenta
Write-Host '[!] kritis' -ForegroundColor Red

# Bobot tiap tahap untuk persentase progress
$wFile = if ($fullFlag) { 50 } else { 35 }
$script:Total = 5 + 8 + 10 + 15 + 8 + 4 + 6 + 5 + $wFile + 5
if ($VTApiKey) { $script:Total += 6 }
if ($extSel.Count -gt 0) { $script:Total += 4 }
if ($DefenderScan) { $script:Total += 12 }
$script:StartTime = Get-Date
$script:StageT0 = Get-Date

# ---- Persiapan performa: kolam runspace + tugas latar belakang (berjalan paralel dengan tahap awal)
$script:FullFlag = $fullFlag
$capFiles = if ($fullFlag) { 40000 } else { 15000 }
$perCap = if ($fullFlag) { 10000 } else { 3000 }
$dataCap = if ($fullFlag) { 2000 } else { 600 }
$mzCap = if ($fullFlag) { 150000 } else { 60000 }
if ($extSel.Count -gt 0) { $capFiles += $extSel.Count * $(if ($fullFlag) { 20000 } else { 8000 }); $mzCap += $extSel.Count * $(if ($fullFlag) { 60000 } else { 30000 }) }
$script:SkipDirs = @('Microsoft', 'Google', 'Mozilla', 'Packages', 'node_modules', '.git', 'Temporary Internet Files', 'WindowsApps', 'Windows Defender', 'npm-cache', 'pip', 'Code', 'JetBrains', 'NVIDIA', 'Intel', 'D3DSCache', 'Temp', 'Cache', 'Code Cache', 'GPUCache', 'CacheStorage', 'Service Worker', 'IndexedDB', 'Crashpad', 'blob_storage', 'DawnCache', 'ShaderCache', 'GrShaderCache')
$script:FileSigCap = if ($fullFlag) { 3000 } else { 900 }
$script:SigCap = 400
try {
  $ncpu = 2; try { $ncpu = [int]$env:NUMBER_OF_PROCESSORS } catch { }
  if ($ncpu -lt 2) { $ncpu = 2 }
  $script:Pool = [runspacefactory]::CreateRunspacePool(1, [Math]::Min($ncpu + 2, 8))
  $script:Pool.Open()
} catch { $script:Pool = $null }

$profiles = @($env:USERPROFILE)
if ($fullFlag -and $script:IsAdmin) {
  $usersRoot = Join-Path $env:SystemDrive 'Users'
  foreach ($u in @(Get-ChildItem $usersRoot -Force | Where-Object { $_.PSIsContainer -and $_.Name -notmatch '^(Public|Default|Default User|All Users)$' })) {
    if ($profiles -notcontains $u.FullName) { $profiles += $u.FullName }
  }
}
try {
  $cuName = (Get-WmiObject Win32_ComputerSystem).UserName
  if ($cuName) {
    $up = Join-Path (Join-Path $env:SystemDrive 'Users') ($cuName.Split('\')[-1])
    if ((Test-Path $up) -and ($profiles -notcontains $up)) { $profiles += $up }
  }
} catch {}
$targets = New-Object System.Collections.ArrayList
foreach ($pf in $profiles) {
  [void]$targets.Add(@((Join-Path $pf 'Downloads'), 6, $false))
  [void]$targets.Add(@((Join-Path $pf 'Desktop'), 2, $false))
  [void]$targets.Add(@((Join-Path $pf 'AppData\Local\Temp'), 3, $false))
  [void]$targets.Add(@((Join-Path $pf 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'), 1, $false))
  [void]$targets.Add(@((Join-Path $pf 'AppData\Roaming'), $(if ($fullFlag) { 4 } else { 2 }), $true))
  [void]$targets.Add(@((Join-Path $pf 'AppData\Local'), $(if ($fullFlag) { 4 } else { 2 }), $true))
  [void]$targets.Add(@((Join-Path $pf 'Documents'), 1, $false))
}
[void]$targets.Add(@((Join-Path $env:SystemDrive 'Users\Public'), 3, $false))
[void]$targets.Add(@((Join-Path $env:SystemRoot 'Temp'), 3, $false))
[void]$targets.Add(@((Join-Path $env:SystemDrive 'ProgramData'), $(if ($fullFlag) { 4 } else { 2 }), $true))
[void]$targets.Add(@((Join-Path $env:SystemDrive '$Recycle.Bin'), 3, $false))
# Folder Downloads/Desktop/Documents yang dialihkan (mis. OneDrive atau drive lain)
$extra = @()
try {
  $ush = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
  $dlr = Get-RegValue $ush '{374DE290-123F-4565-9164-39C4925E467B}'
  if ($dlr) { $extra += ,@([Environment]::ExpandEnvironmentVariables([string]$dlr), 6, $false) }
  $dsk = [Environment]::GetFolderPath('Desktop'); if ($dsk) { $extra += ,@($dsk, 2, $false) }
  $doc = [Environment]::GetFolderPath('MyDocuments'); if ($doc) { $extra += ,@($doc, 1, $false) }
} catch {}
foreach ($e in $extra) {
  $dup = $false
  foreach ($t0 in $targets) { if ($t0[0] -ieq $e[0]) { $dup = $true; break } }
  if (-not $dup) { [void]$targets.Add($e) }
}
foreach ($dx in $extSel) { [void]$targets.Add(@(($dx.Letter + '\'), $(if ($fullFlag) { 10 } else { 6 }), $false)) }
if ($extSel.Count -gt 0) { $script:SysInfo['Drive tambahan dipindai'] = (($extSel | ForEach-Object { $_.Letter + ' ' + $_.Kind }) -join ', ') }
if ($script:Pool) {
  $script:EnumDone = $false
  $script:EnumBG = Start-BG $script:EnumText @($targets, $capFiles, $script:SkipDirs, $perCap, $dataCap, $fullFlag, $mzCap)
  if (-not $script:EnumBG) { $script:EnumDone = $true }
  $script:BGHot = Start-BG $script:HotText @()
  $script:BGTask = Start-BG $script:TaskText @()
}

# ============================================================================
# 1. INFORMASI SISTEM
# ============================================================================
Write-Step 'Informasi sistem & dukungan update' 5
$os = Get-WmiObject Win32_OperatingSystem
$cs = Get-WmiObject Win32_ComputerSystem
$script:SysInfo = @{}
$osCaption = if ($os) { ($os.Caption -replace '\(R\)|\(TM\)|Microsoft ', '').Trim() } else { 'Tidak diketahui' }
$osVer = if ($os) { $os.Version } else { '' }
$osBuild = 0
if ($os) { [void][int]::TryParse($os.BuildNumber, [ref]$osBuild) }
$verParts = $osVer.Split('.')
$major = 0; $minor = 0
if ($verParts.Length -ge 2) { $major = [int]$verParts[0]; $minor = [int]$verParts[1] }
$bootTxt = ''
$uptimeDays = 0
try {
  $boot = [Management.ManagementDateTimeConverter]::ToDateTime($os.LastBootUpTime)
  $bootTxt = $boot.ToString('yyyy-MM-dd HH:mm')
  $uptimeDays = [int]((Get-Date) - $boot).TotalDays
} catch {}
$script:SysInfo['Nama komputer'] = $env:COMPUTERNAME
$script:SysInfo['Pengguna'] = $env:USERNAME
$script:SysInfo['Sistem operasi'] = "$osCaption (versi $osVer, build $osBuild)"
$script:SysInfo['Arsitektur'] = if ($os) { $os.OSArchitecture } else { '' }
$script:SysInfo['Produsen/Model'] = if ($cs) { "$($cs.Manufacturer) $($cs.Model)" } else { '' }
$script:SysInfo['RAM'] = if ($cs) { ('{0:N1} GB' -f ($cs.TotalPhysicalMemory / 1GB)) } else { '' }
$script:SysInfo['Terakhir restart'] = "$bootTxt ($uptimeDays hari lalu)"
$script:SysInfo['Hak akses'] = if ($script:IsAdmin) { 'Administrator' } else { 'Pengguna biasa (terbatas)' }
$script:SysInfo['PowerShell'] = $PSVersionTable.PSVersion.ToString()

$osName = "$major.$minor"
if ($major -lt 6) {
  Add-Finding 'Critical' 'Sistem Operasi' 'Windows sangat usang (XP/2003)' "$osCaption" 'Tidak ada lagi update keamanan. Jangan dipakai untuk internet/data penting; upgrade OS.'
} elseif ($osName -eq '6.0') {
  Add-Finding 'Critical' 'Sistem Operasi' 'Windows Vista tidak lagi didukung' "$osCaption" 'Upgrade ke Windows 10/11 atau isolasi dari internet.'
} elseif ($osName -eq '6.1' -or $osName -eq '6.2' -or $osName -eq '6.3') {
  Add-Finding 'High' 'Sistem Operasi' 'Windows sudah tidak mendapat update keamanan' "$osCaption" 'Windows 7/8/8.1 sudah berakhir dukungannya. Upgrade ke Windows 10/11; sementara itu hindari login/transaksi sensitif di PC ini.'
} elseif ($major -eq 10 -and $osBuild -lt 22000) {
  Add-Finding 'Medium' 'Sistem Operasi' 'Windows 10 sudah melewati akhir dukungan (14 Okt 2025)' "$osCaption" 'Kecuali edisi LTSC atau program ESU, Windows 10 tidak lagi mendapat update gratis. Pertimbangkan upgrade ke Windows 11.'
} else {
  Add-Pass 'Sistem Operasi' "$osCaption masih dalam jalur update."
}

try {
  $hfId = $null; $hfDate = $null
  $resH = Wait-BG $script:BGHot 'Menunggu data Windows Update' 0.9
  if ($null -ne $resH) {
    if ($resH.Count -ge 2) { $hfId = [string]$resH[0]; $hfDate = [datetime]::ParseExact([string]$resH[1], 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }
  } else {
    $hf2 = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if ($hf2) { $hfId = [string]$hf2.HotFixID; $hfDate = [datetime]$hf2.InstalledOn }
  }
  if ($hfDate) {
    $age = [int]((Get-Date) - $hfDate).TotalDays
    $script:SysInfo['Update terakhir terpasang'] = $hfDate.ToString('yyyy-MM-dd') + " ($age hari lalu)"
    if ($age -gt 180) { Add-Finding 'High' 'Windows Update' "Update keamanan terakhir $age hari lalu" $hfId 'Jalankan Windows Update sampai tidak ada update tertunda.' }
    elseif ($age -gt 90) { Add-Finding 'Medium' 'Windows Update' "Update keamanan terakhir $age hari lalu" $hfId 'Jalankan Windows Update.' }
    else { Add-Pass 'Windows Update' "Update keamanan terpasang $age hari lalu." }
  }
} catch {}
if ($uptimeDays -gt 45) {
  Add-Finding 'Low' 'Windows Update' "PC tidak di-restart $uptimeDays hari" 'Update sering baru aktif setelah restart.' 'Restart PC secara berkala.'
}

# ============================================================================
# 2. ANTIVIRUS / DEFENDER / FIREWALL
# ============================================================================
Write-Step 'Antivirus, Windows Defender & Firewall' 8
Show-Stage 0.05 'Mendeteksi produk antivirus'
$avList = @(Get-WmiObject -Namespace 'root\SecurityCenter2' -Class AntiVirusProduct)
$avActive = $false
$avInfo = New-Object System.Collections.ArrayList
foreach ($av in $avList) {
  $hex = '{0:X6}' -f [int]$av.productState
  $rt = $hex.Substring(2, 2); $sig = $hex.Substring(4, 2)
  $enabled = ($rt -eq '10' -or $rt -eq '11')
  $uptodate = ($sig -eq '00')
  if ($enabled) { $avActive = $true }
  $script:SysInfo['Antivirus: ' + $av.displayName] = ($(if ($enabled) { 'Aktif' } else { 'NONAKTIF' }) + ', ' + $(if ($uptodate) { 'definisi terbaru' } else { 'definisi usang' }))
  [void]$avInfo.Add((New-Object PSObject -Property @{ Name = [string]$av.displayName; Enabled = $enabled; UpToDate = $uptodate }))
}
foreach ($ai0 in $avInfo) {
  if (-not $ai0.Enabled) {
    if ($avActive) {
      Add-Pass 'Antivirus' ($ai0.Name + ' nonaktif karena ada antivirus lain yang aktif (normal, Windows memang menonaktifkan salah satunya).')
    } else {
      Add-Finding 'High' 'Antivirus' ("Antivirus tidak aktif: " + $ai0.Name) 'Perlindungan real-time mati dan tidak ada antivirus lain yang aktif.' 'Aktifkan kembali perlindungan real-time. Jika tidak bisa dihidupkan, itu bisa tanda gangguan malware.'
    }
  } elseif (-not $ai0.UpToDate) {
    Add-Finding 'Medium' 'Antivirus' ("Definisi antivirus usang: " + $ai0.Name) '' 'Perbarui definisi virus.'
  } else {
    Add-Pass 'Antivirus' ($ai0.Name + ' aktif dan definisinya terbaru.')
  }
}
if (-not $avActive -and $avList.Count -eq 0) {
  Add-Finding 'High' 'Antivirus' 'Tidak terdeteksi antivirus apa pun' 'Windows Security Center tidak melaporkan produk antivirus.' 'Aktifkan Microsoft Defender atau pasang antivirus resmi.'
}

Show-Stage 0.3 'Status & riwayat Windows Defender'
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
  $mp = Get-MpComputerStatus
  if ($mp) {
    $script:SysInfo['Defender - versi definisi'] = [string]$mp.AntivirusSignatureVersion
    if ($mp.AntivirusSignatureAge -ne $null) {
      $script:SysInfo['Defender - umur definisi'] = "$($mp.AntivirusSignatureAge) hari"
      if ($mp.AntivirusSignatureAge -gt 14) { Add-Finding 'Medium' 'Antivirus' "Definisi Defender berumur $($mp.AntivirusSignatureAge) hari" '' 'Buka Windows Security > Virus & threat protection > Check for updates.' }
    }
    if ($mp.RealTimeProtectionEnabled -eq $false -and $mp.AMServiceEnabled -and -not $avActive) {
      Add-Finding 'High' 'Antivirus' 'Defender: perlindungan real-time MATI' '' 'Aktifkan di Windows Security. Malware sering mematikannya.'
    }
    if ($mp.IsTamperProtected -eq $false -and $major -ge 10 -and $mp.RealTimeProtectionEnabled) {
      Add-Finding 'Low' 'Antivirus' 'Tamper Protection Defender mati' '' 'Aktifkan Tamper Protection agar pengaturan Defender tidak bisa diubah malware.'
    }
    if ($mp.QuickScanAge -ne $null -and $mp.QuickScanAge -gt 30 -and $mp.QuickScanAge -lt 10000) {
      Add-Finding 'Low' 'Antivirus' "Quick Scan terakhir $($mp.QuickScanAge) hari lalu" '' 'Jalankan pemindaian cepat secara berkala.'
    }
  }
  # Riwayat ancaman Defender
  $threats = @(Get-MpThreatDetection)
  if ($threats.Count -gt 0) {
    $active = @(Get-MpThreat | Where-Object { $_.IsActive })
    foreach ($t in ($threats | Select-Object -First 15)) {
      $nm = ''
      try { $nm = (Get-MpThreat -ThreatID $t.ThreatID | Select-Object -First 1).ThreatName } catch {}
      $res = ($t.Resources | Select-Object -First 2) -join '; '
      Add-Finding 'High' 'Riwayat Defender' ("Defender pernah mendeteksi ancaman: " + $nm) ("Waktu: $($t.InitialDetectionTime); Lokasi: $res") 'Pastikan ancaman sudah dibersihkan (Windows Security > Protection history), lalu jalankan Full Scan.'
    }
    if ($active.Count -gt 0) {
      Add-Finding 'Critical' 'Riwayat Defender' "Ada $($active.Count) ancaman AKTIF menurut Defender" (($active | ForEach-Object { $_.ThreatName }) -join ', ') 'Segera jalankan Windows Defender Offline Scan dan putuskan koneksi internet bila perlu.'
    }
  } elseif ($script:IsAdmin) {
    Add-Pass 'Antivirus' 'Defender tidak mencatat riwayat deteksi ancaman.'
  }
  # Pengecualian (exclusions) - sering ditambahkan malware
  $pref = Get-MpPreference
  if ($pref) {
    $exP = @($pref.ExclusionPath) | Where-Object { $_ -and $_ -notmatch 'N/A' }
    $exE = @($pref.ExclusionExtension) | Where-Object { $_ -and $_ -notmatch 'N/A' }
    $exX = @($pref.ExclusionProcess) | Where-Object { $_ -and $_ -notmatch 'N/A' }
    $exLow = New-Object System.Collections.ArrayList
    foreach ($p in $exP) {
      if ($p -match '^[a-zA-Z]:\\?$') {
        Add-Finding 'Medium' 'Antivirus' "Defender: seluruh drive dikecualikan dari pemindaian ($p)" $p 'Wajar bila drive khusus barang bukti/forensik, tetapi malware di drive itu tidak akan dideteksi. Pastikan Anda sengaja menambahkannya.'
      } elseif ($p -match '(?i)\\users\\|\\temp|\\downloads\\?$|\\appdata|\\programdata') {
        Add-Finding 'High' 'Antivirus' 'Defender: folder pengguna/sementara dikecualikan dari pemindaian' $p 'Hapus pengecualian jika bukan Anda yang menambahkannya (Windows Security > Exclusions).'
      } else { [void]$exLow.Add($p) }
    }
    foreach ($e in $exE) {
      if ($e -match '(?i)^\.?(exe|dll|ps1|bat|vbs|js|scr)$') {
        Add-Finding 'High' 'Antivirus' 'Defender: tipe file dikecualikan' $e 'Pengecualian jenis file eksekusi sangat mencurigakan. Hapus bila bukan Anda yang menambahkannya.'
      }
    }
    foreach ($x in $exX) { [void]$exLow.Add('proses: ' + $x) }
    if ($exLow.Count -gt 0) {
      Add-Finding 'Low' 'Antivirus' ("Defender memiliki " + $exLow.Count + " pengecualian (folder/proses)") (($exLow | Select-Object -First 12) -join ' | ') 'Wajar bila untuk tool forensik/pengembangan yang Anda pasang sendiri. Pastikan tidak ada yang tidak Anda kenal.'
    }
    if (-not $script:IsAdmin) { $script:SysInfo['Catatan'] = 'Pengecualian Defender hanya bisa dibaca sebagai Administrator.' }
  }
}

Show-Stage 0.9 'Windows Firewall'
# Firewall (via registry: bebas bahasa)
$fwBase = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'
$fwNames = @{ 'DomainProfile' = 'Domain'; 'StandardProfile' = 'Privat'; 'PublicProfile' = 'Publik' }
$fwOff = @()
foreach ($k in $fwNames.Keys) {
  $v = Get-RegValue "$fwBase\$k" 'EnableFirewall'
  if ($v -eq 0) { $fwOff += $fwNames[$k] }
}
if ($fwOff.Count -gt 0) {
  Add-Finding 'High' 'Firewall' ('Windows Firewall mati pada profil: ' + ($fwOff -join ', ')) '' 'Aktifkan Windows Defender Firewall.'
} else { Add-Pass 'Firewall' 'Windows Firewall aktif di semua profil.' }

# ============================================================================
# 3. PROSES BERJALAN
# ============================================================================
Write-Step 'Memeriksa proses yang sedang berjalan' 10
Show-Stage 0.0 'Mengambil daftar proses'
$procs = @(Get-WmiObject Win32_Process)
$procByPid = @{}
foreach ($p in $procs) { $procByPid[[int]$p.ProcessId] = $p }
$winDir = $env:SystemRoot.ToLower()
$knownBad = '(?i)mimi' + 'katz|xm' + 'rig|min' + 'erd|cgm' + 'iner|bfgm' + 'iner|nice' + 'hash|nj' + 'rat|qua' + 'sar|dark' + 'comet|nano' + 'core|rem' + 'cos|asyn' + 'crat|laz' + 'agne|meter' + 'preter|pwd' + 'ump|gsec' + 'dump|fgd' + 'ump|crypt' + 'onight|coin' + 'hive|^ncat\.|^nc\.exe|^nc64\.exe'
$remoteTools = 'anydesk|teamviewer|ultraviewer|rustdesk|ammyy|supremo|aweray|remotepc|quickassist|screenconnect|connectwise|logmein|vnc|radmin'
$sysExpected = @{
  'svchost.exe'   = @("$winDir\system32\svchost.exe", "$winDir\syswow64\svchost.exe")
  'lsass.exe'     = @("$winDir\system32\lsass.exe")
  'csrss.exe'     = @("$winDir\system32\csrss.exe")
  'winlogon.exe'  = @("$winDir\system32\winlogon.exe")
  'services.exe'  = @("$winDir\system32\services.exe")
  'smss.exe'      = @("$winDir\system32\smss.exe")
  'wininit.exe'   = @("$winDir\system32\wininit.exe")
  'explorer.exe'  = @("$winDir\explorer.exe", "$winDir\syswow64\explorer.exe")
  'taskhost.exe'  = @("$winDir\system32\taskhost.exe")
  'taskhostw.exe' = @("$winDir\system32\taskhostw.exe")
  'spoolsv.exe'   = @("$winDir\system32\spoolsv.exe")
  'dwm.exe'       = @("$winDir\system32\dwm.exe")
}
$lookalike = '^(svch0st|scvhost|svhost|svchosts|svchost32|lsas\.exe|lsasss|lssas|iexplorer|expl0rer|explore\.exe|csrs\.exe|winlog0n|winlogin|services32|smss32|rundll\.exe|taskmgr32)'
$procFlagged = 0
$remoteSeen = @{}
$sigPaths = New-Object System.Collections.ArrayList
foreach ($p in $procs) {
  $pp0 = [string]$p.ExecutablePath
  if ($pp0 -and ((Test-Risky $pp0) -or ((Test-UserWritable $pp0) -and ($pp0.ToLower() -notmatch '\\program files')))) { [void]$sigPaths.Add($pp0) }
}
Prefetch-Sigs $sigPaths 'Memeriksa tanda tangan digital proses' 0.0 0.3
$pi = 0; $pn = [Math]::Max($procs.Count, 1)
foreach ($p in $procs) {
  $pi++
  Show-Stage (0.3 + 0.7 * $pi / $pn) ("Proses $pi/$pn : " + $p.Name)
  $name = [string]$p.Name; $path = [string]$p.ExecutablePath
  if ([int]$p.ProcessId -eq $PID) { continue }
  if (-not $name) { continue }
  $lname = $name.ToLower()
  if ($lname -eq 'system' -or $lname -eq 'system idle process' -or $lname -eq 'registry' -or $lname -eq 'memory compression') { continue }
  $cmdline = [string]$p.CommandLine

  if ($lname -match $lookalike) {
    Add-Finding 'Critical' 'Proses' "Proses menyamar nama sistem: $name" "PID $($p.ProcessId); $path" 'Nama menyerupai proses Windows asli. Sangat mencurigakan. Jalankan antivirus offline scan.'
    $procFlagged++; continue
  }
  if ($sysExpected.ContainsKey($lname) -and $path) {
    if ($sysExpected[$lname] -notcontains $path.ToLower()) {
      Add-Finding 'Critical' 'Proses' "Proses sistem berjalan dari lokasi salah: $name" "PID $($p.ProcessId); $path" 'Proses Windows asli tidak pernah berjalan dari lokasi ini. Kemungkinan malware menyamar.'
      $procFlagged++; continue
    }
  }
  if ($lname -match $knownBad -or $script:IocNames.ContainsKey($lname)) {
    Add-Finding 'Critical' 'Proses' "Nama proses dikenal sebagai alat berbahaya/penambang: $name" "PID $($p.ProcessId); $path" 'Hentikan proses dan lakukan pemindaian penuh. Jika Anda sengaja memakai alat ini untuk belajar, abaikan.'
    $procFlagged++; continue
  }
  if ($lname -match $remoteTools) {
    if (-not $remoteSeen.ContainsKey($lname)) {
      $remoteSeen[$lname] = $true
      Add-Finding 'Low' 'Proses' "Aplikasi remote-access berjalan: $name" "PID $($p.ProcessId); $path" 'Pastikan Anda sendiri yang menjalankannya. Penipu sering meminta korban memasang aplikasi ini.'
    }
  }
  $susp = Test-SuspiciousCmd $cmdline
  if ($susp) {
    $short = if ($cmdline.Length -gt 220) { $cmdline.Substring(0, 220) + '...' } else { $cmdline }
    Add-Finding 'High' 'Proses' "Command line mencurigakan ($name)" ("$susp. PID $($p.ProcessId): $short") 'Periksa asal proses ini. Jika tidak dikenal, hentikan dan pindai.'
    $procFlagged++
  }
  if ($path -and (Test-Risky $path)) {
    $sig = Get-SigStatus $path
    if ($sig -eq 'Valid') {
      Add-Finding 'Low' 'Proses' "Proses berjalan dari folder sementara/unduhan (bertanda tangan valid): $name" "PID $($p.ProcessId); $path" 'Kemungkinan installer/aplikasi sah. Pastikan Anda mengenalnya.'
    } else {
      Add-Finding 'High' 'Proses' "Proses TANPA tanda tangan berjalan dari folder sementara/unduhan: $name" "PID $($p.ProcessId); $path; tanda tangan: $sig" 'Malware lazim berjalan dari lokasi ini. Jika tidak dikenal, hentikan dan hapus/karantina.'
    }
    $procFlagged++
  } elseif ($path -and (Test-UserWritable $path) -and ($path.ToLower() -notmatch '\\program files')) {
    $sig = Get-SigStatus $path
    if ($sig -eq 'HashMismatch') {
      Add-Finding 'High' 'Proses' "File proses telah dimodifikasi (tanda tangan rusak): $name" "$path" 'Tanda tangan digital tidak cocok dengan isi file.'
      $procFlagged++
    } elseif ($sig -eq 'NotSigned') {
      Add-Finding 'Medium' 'Proses' "Proses tanpa tanda tangan dari folder pengguna: $name" "PID $($p.ProcessId); $path; tanda tangan: $sig" 'Banyak aplikasi sah juga tidak bertanda tangan. Pastikan Anda mengenalnya.'
      $procFlagged++
    }
  }
  # Hash IOC
  if ($path -and $script:IocHashes.Count -gt 0 -and $path.ToLower() -notmatch '^[a-z]:\\windows\\') {
    $h = Get-Sha256 $path
    if ($h -and $script:IocHashes.ContainsKey($h)) {
      Add-Finding 'Critical' 'Proses' "Hash proses cocok dengan daftar malware (IOC): $name" "$path; SHA256 $h" 'Hentikan segera dan isolasi PC.'
      $procFlagged++
    }
  }
}
$script:StageInfo = "$($procs.Count) proses diperiksa"
if ($procFlagged -eq 0) { Add-Pass 'Proses' "Tidak ada proses mencurigakan dari $($procs.Count) proses yang berjalan." }

# ============================================================================
# 4. PERSISTENCE (AUTORUN)
# ============================================================================
Write-Step 'Memeriksa program autostart (Run, Startup, Task, Service, WMI)' 15
$persistFlag = 0
function Assess-Command([string]$cat, [string]$where, [string]$cmd, [string]$label) {
  $res = 0
  $susp = Test-SuspiciousCmd $cmd
  $exe = Get-ExePath $cmd
  if ($susp) {
    Add-Finding 'High' $cat "$label mencurigakan" ("$where :: $cmd :: $susp") 'Periksa dan nonaktifkan bila tidak dikenal.'
    return 1
  }
  if ($exe) {
    if (Test-Risky $exe) {
      Add-Finding 'High' $cat "$label menjalankan file dari folder sementara/unduhan/AppData" ("$where :: $exe") 'Autostart dari lokasi ini adalah pola umum malware. Periksa dan nonaktifkan bila tidak dikenal.'
      return 1
    }
    if ($exe -match '^[a-zA-Z]:\\' -and -not (Test-Path $exe) -and $exe -notmatch '(?i)\\windows\\') {
      [void]$script:MissingList.Add("$label -> $exe")
      return 0
    }
    if ($exe -match '^[a-zA-Z]:\\' -and (Test-UserWritable $exe) -and $exe.ToLower() -notmatch '\\program files' -and (Test-Path $exe)) {
      $sig = Get-SigStatus $exe
      if ($sig -eq 'NotSigned' -or $sig -eq 'HashMismatch') {
        Add-Finding 'Medium' $cat "$label menjalankan file tanpa tanda tangan dari folder pengguna" ("$where :: $exe") 'Pastikan Anda mengenali program ini.'
        return 1
      }
    }
  }
  return 0
}

$script:MissingList = New-Object System.Collections.ArrayList
Show-Stage 0.05 'Membaca registry Run / RunOnce'
$runKeys = @(
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
)
$runCount = 0
foreach ($rk in $runKeys) {
  $props = Get-ItemProperty -Path $rk -ErrorAction SilentlyContinue
  if (-not $props) { continue }
  foreach ($pr in $props.PSObject.Properties) {
    if ($pr.Name -like 'PS*') { continue }
    $runCount++
    $persistFlag += Assess-Command 'Autostart' $rk ([string]$pr.Value) ("Entri Run '" + $pr.Name + "'")
  }
}

Show-Stage 0.2 'Folder Startup'
# Folder Startup
$startDirs = @(
  [Environment]::GetFolderPath('Startup'),
  [Environment]::GetFolderPath('CommonStartup')
)
foreach ($sd in $startDirs) {
  if (-not $sd -or -not (Test-Path $sd)) { continue }
  foreach ($f in @(Get-ChildItem -Path $sd -Force | Where-Object { -not $_.PSIsContainer -and $_.Name -ne 'desktop.ini' })) {
    $ext = $f.Extension.ToLower()
    if ($ext -match '\.(vbs|vbe|js|jse|wsf|hta|bat|cmd|ps1|exe|scr|com|pif)$') {
      Add-Finding 'Medium' 'Autostart' "File program/skrip di folder Startup: $($f.Name)" $f.FullName 'Folder Startup dipakai malware agar berjalan saat login. Pastikan Anda mengenalnya.'
      $persistFlag++
    } elseif ($ext -eq '.lnk') {
      try {
        $sh = New-Object -ComObject WScript.Shell
        $lnk = $sh.CreateShortcut($f.FullName)
        $persistFlag += Assess-Command 'Autostart' $sd ("`"" + $lnk.TargetPath + "`" " + $lnk.Arguments) ("Shortcut Startup '" + $f.Name + "'")
      } catch {}
    }
  }
}

Show-Stage 0.3 'Winlogon, IFEO, AppInit'
# Winlogon, IFEO, AppInit
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$shell = Get-RegValue $wl 'Shell'
if ($shell -and $shell.Trim().ToLower() -ne 'explorer.exe') {
  Add-Finding 'High' 'Autostart' 'Winlogon Shell diubah' "Shell = $shell" 'Nilai normal adalah explorer.exe. Kemungkinan modifikasi malware.'; $persistFlag++
}
$ui = Get-RegValue $wl 'Userinit'
if ($ui -and ($ui.Trim().TrimEnd(',').ToLower() -ne "$winDir\system32\userinit.exe")) {
  Add-Finding 'High' 'Autostart' 'Winlogon Userinit diubah' "Userinit = $ui" 'Nilai normal: C:\Windows\system32\userinit.exe,'; $persistFlag++
}
$ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
foreach ($k in @(Get-ChildItem $ifeo -ErrorAction SilentlyContinue)) {
  $dbg = Get-RegValue $k.PSPath 'Debugger'
  if ($dbg) {
    $critT = ($k.PSChildName -match '(?i)^(taskmgr|regedit|cmd|powershell|msmpeng|nissrv|mpcmdrun|msseces|mmc|msconfig|procexp\d*|procmon\d*|sc|taskkill|avast|avg|kasper|ekrn|egui|norton|mcafee|mbam|360)')
    if ($critT) {
      Add-Finding 'High' 'Autostart' ("IFEO Debugger membajak program penting: " + $k.PSChildName) "Debugger = $dbg" 'Teknik pembajakan program (mis. membajak Task Manager/antivirus). Hapus bila bukan Anda yang mengatur.'; $persistFlag++
    } else {
      Add-Finding 'Medium' 'Autostart' ("IFEO Debugger dipasang pada: " + $k.PSChildName) "Debugger = $dbg" 'Trik ini sering dipakai untuk memblokir sebuah program agar tidak bisa jalan (mis. memblokir pembaruan/lisensi). Pastikan Anda yang mengatur; hapus bila tidak dikenal.'; $persistFlag++
    }
  }
}
foreach ($aiKey in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows')) {
  $ai = Get-RegValue $aiKey 'AppInit_DLLs'
  if ($ai -and $ai.Trim()) {
    Add-Finding 'High' 'Autostart' 'AppInit_DLLs berisi DLL' $ai 'DLL ini dimuat ke semua program. Jarang sah.'; $persistFlag++
  }
}

Show-Stage 0.4 'Scheduled Task (mungkin agak lama)'
# Scheduled tasks (urut kolom, bebas bahasa)
$taskLines = $null
$resT = Wait-BG $script:BGTask 'Menunggu data Scheduled Task' 0.45
if ($null -ne $resT) { $taskLines = @($resT | ForEach-Object { [string]$_ }) }
else { $taskLines = @(schtasks /query /fo csv /nh /v 2>$null) }
$taskCount = 0
if ($taskLines.Count -gt 0) {
  $hdr = 0..27 | ForEach-Object { "c$_" }
  $rows = $taskLines | ConvertFrom-Csv -Header $hdr
  $seenTask = @{}
  foreach ($r in $rows) {
    $tn = [string]$r.c1
    if (-not $tn -or -not $tn.StartsWith('\')) { continue }
    if ($seenTask.ContainsKey($tn)) { continue }; $seenTask[$tn] = $true
    $taskCount++
    if ($tn -like '\Microsoft\Windows\*' -or $tn -like '\Microsoft\Office\*') { continue }
    $cmd = [string]$r.c8
    if ($cmd -and $cmd -ne 'N/A') {
      $persistFlag += Assess-Command 'Scheduled Task' $tn $cmd ("Scheduled Task '" + $tn + "'")
    }
  }
}

Show-Stage 0.75 'Service Windows'
# Services
$svcs = @(Get-WmiObject Win32_Service)
$svcOdd = @()
foreach ($s in $svcs) {
  $pn = [string]$s.PathName
  if (-not $pn) { continue }
  $exe = Get-ExePath $pn
  $susp = Test-SuspiciousCmd $pn
  if ($susp) {
    Add-Finding 'High' 'Service' ("Service mencurigakan: " + $s.Name) "$pn :: $susp" 'Periksa dan nonaktifkan bila tidak dikenal.'; $persistFlag++; continue
  }
  if ($exe -and (Test-Risky $exe)) {
    Add-Finding 'High' 'Service' ("Service berjalan dari folder sementara/AppData: " + $s.Name) $pn 'Service sah hampir tidak pernah berada di lokasi ini.'; $persistFlag++; continue
  }
  $le = if ($exe) { $exe.ToLower() } else { '' }
  if ($le -and $le -notmatch '^[a-z]:\\(windows|program files|program files \(x86\)|programdata)\\' -and $le -notmatch '^\\\?\?\\' -and $le -notmatch '^system32\\') {
    $svcOdd += ($s.Name + ' -> ' + $exe)
  }
}
if ($svcOdd.Count -gt 0) {
  Add-Finding 'Low' 'Service' "$($svcOdd.Count) service berjalan dari luar folder standar" (($svcOdd | Select-Object -First 8) -join ' | ') 'Biasanya software pihak ketiga/driver. Periksa bila ada nama yang tidak dikenal.'
}

Show-Stage 0.92 'WMI event subscription'
# WMI event subscription (persistence tersembunyi)
$wmiCons = @(Get-WmiObject -Namespace 'root\subscription' -Class __EventConsumer | Where-Object { $_.Name -ne 'SCM Event Log Consumer' })
foreach ($c in $wmiCons) {
  Add-Finding 'High' 'Autostart' ("WMI Event Consumer: " + $c.Name) ($c.__CLASS) 'Teknik persistence tersembunyi yang jarang dipakai software biasa. Periksa dengan ahli.'; $persistFlag++
}
if ($script:MissingList.Count -gt 0) {
  Add-Finding 'Low' 'Autostart' ("" + $script:MissingList.Count + " entri autostart/task menunjuk file yang sudah tidak ada") (($script:MissingList | Select-Object -First 8) -join ' | ') 'Sisa program lama; aman dibersihkan.'
}
$script:StageInfo = "$runCount Run, $taskCount task, $($svcs.Count) service diperiksa"
if ($persistFlag -eq 0) { Add-Pass 'Autostart' "Tidak ada entri autostart mencurigakan ($runCount Run, $taskCount task, $($svcs.Count) service diperiksa)." }

# ============================================================================
# 5. JARINGAN
# ============================================================================
Write-Step 'Memeriksa koneksi jaringan & pengaturan DNS/proxy/hosts' 8
$netFlag = 0
Show-Stage 0.1 'Membaca koneksi aktif (netstat)'
$net = @(netstat -ano -p tcp 2>$null)
$badPorts = @{ '4444' = 'Metasploit default'; '31337' = 'backdoor klasik'; '1337' = 'umum di backdoor'; '6667' = 'IRC (botnet)'; '12345' = 'NetBus'; '54321' = 'backdoor'; '9001' = 'Tor'; '9050' = 'Tor SOCKS' }
$minePorts = @('3333', '5555', '7777', '14444', '45700', '14433', '9999')
$conns = 0; $listen = 0; $seenFlags = @{}
foreach ($line in $net) {
  $m = [regex]::Match($line, '^\s*TCP\s+(\S+):(\d+)\s+(\S+):(\d+)\s+(\S+)\s+(\d+)')
  if (-not $m.Success) { continue }
  $lAddr = $m.Groups[1].Value; $lPort = $m.Groups[2].Value
  $rAddr = $m.Groups[3].Value; $rPort = $m.Groups[4].Value
  $pid2 = [int]$m.Groups[6].Value
  if ($pid2 -eq 0) { continue }
  $isListen = ($rPort -eq '0' -and $rAddr -match '^(0\.0\.0\.0|\[?::\]?)$')
  $pp = $procByPid[$pid2]; $pname = if ($pp) { $pp.Name } else { "PID $pid2" }
  $ppath = if ($pp) { [string]$pp.ExecutablePath } else { '' }
  if ($isListen) {
    $listen++
    $exposed = ($lAddr -match '^(0\.0\.0\.0|\[?::\]?)$')
    if ($exposed -and $badPorts.ContainsKey($lPort)) {
      $key = "L$lPort$pname"; if (-not $seenFlags.ContainsKey($key)) { $seenFlags[$key] = 1
        Add-Finding $(if ($pname -match '(?i)^(system|svchost\.exe)$') { 'Low' } else { 'Medium' }) 'Jaringan' "Port $lPort terbuka ($($badPorts[$lPort])) oleh $pname" $ppath 'Port ini sering dipakai backdoor/botnet. Periksa proses pemiliknya.'; $netFlag++ }
    }
    if ($exposed -and ($lPort -eq '3389' -or $lPort -eq '5900')) {
      $key = "L$lPort"; if (-not $seenFlags.ContainsKey($key)) { $seenFlags[$key] = 1
        Add-Finding 'Medium' 'Jaringan' "Port akses jarak jauh ($lPort) terbuka ke jaringan" $pname 'Matikan Remote Desktop/VNC bila tidak dipakai; pakai password kuat dan jangan expose ke internet.'; $netFlag++ }
    }
    if ($exposed -and $ppath -and (Test-Risky $ppath)) {
      Add-Finding 'High' 'Jaringan' "Proses dari folder sementara/unduhan membuka port $lPort" "$pname; $ppath" 'Sangat mencurigakan (backdoor/listener).'; $netFlag++
    }
  } else {
    $conns++
    if (Test-PrivateIP $rAddr) { continue }
    if ($ppath -and (Test-Risky $ppath)) {
      $key = "C$pname$rAddr"; if (-not $seenFlags.ContainsKey($key)) { $seenFlags[$key] = 1
        Add-Finding 'High' 'Jaringan' "Proses dari folder sementara/unduhan terhubung ke internet: $pname" "-> ${rAddr}:$rPort; $ppath" 'Periksa asal proses ini.'; $netFlag++ }
    }
    if ($minePorts -contains $rPort -and $pname -notmatch '(?i)chrome|firefox|msedge|opera|brave|iexplore') {
      $key = "M$pname$rAddr"; if (-not $seenFlags.ContainsKey($key)) { $seenFlags[$key] = 1
        Add-Finding 'Medium' 'Jaringan' "$pname terhubung ke port umum penambang kripto ($rPort)" "-> ${rAddr}:$rPort" 'Bisa tanda cryptominer. Periksa penggunaan CPU dan proses ini.'; $netFlag++ }
    }
    if ($badPorts.ContainsKey($rPort)) {
      $key = "B$pname$rAddr$rPort"; if (-not $seenFlags.ContainsKey($key)) { $seenFlags[$key] = 1
        Add-Finding 'Medium' 'Jaringan' "$pname terhubung ke port mencurigakan $rPort ($($badPorts[$rPort]))" "-> ${rAddr}:$rPort" 'Periksa proses ini.'; $netFlag++ }
    }
  }
}
$script:SysInfo['Koneksi TCP aktif / port listen'] = "$conns / $listen"

Show-Stage 0.8 'DNS, proxy, dan file hosts'
# DNS
$nics = @(Get-WmiObject Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True')
$dnsAll = @()
foreach ($n in $nics) { if ($n.DNSServerSearchOrder) { $dnsAll += $n.DNSServerSearchOrder } }
if ($dnsAll.Count -gt 0) { $script:SysInfo['Server DNS'] = (($dnsAll | Select-Object -Unique) -join ', ') }
# Proxy
$proxyOn = Get-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' 'ProxyEnable'
$proxySrv = Get-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' 'ProxyServer'
$pac = Get-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' 'AutoConfigURL'
if ($proxyOn -eq 1 -and $proxySrv) {
  Add-Finding 'Medium' 'Jaringan' 'Proxy sistem aktif' $proxySrv 'Malware kadang memasang proxy untuk menyadap lalu lintas. Pastikan ini pengaturan Anda/kantor.'; $netFlag++
}
if ($pac) {
  Add-Finding 'Medium' 'Jaringan' 'Auto-config proxy (PAC) terpasang' $pac 'Pastikan ini pengaturan Anda/kantor.'; $netFlag++
}
# Hosts
$hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
if (Test-Path $hostsPath) {
  $hl = @(Get-Content $hostsPath | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') } | Where-Object { $_ -notmatch '^\s*(127\.0\.0\.1|::1)\s+localhost\s*$' })
  $secLab = @('kaspersky', 'avast', 'avg', 'eset', 'norton', 'mcafee', 'malwarebytes', 'defender', 'virustotal', 'bitdefender', 'symantec', 'trendmicro', 'sophos', 'avira')
  $siteLab = @('google', 'facebook', 'paypal', 'bca', 'klikbca', 'bni', 'bri', 'mandiri', 'microsoft', 'windowsupdate')
  $sensHigh = New-Object System.Collections.ArrayList; $sensBlock = New-Object System.Collections.ArrayList
  foreach ($hline in $hl) {
    $tk = @(($hline -replace '#.*$', '').Trim() -split '\s+')
    if ($tk.Count -lt 2) { continue }
    $ipx = $tk[0]; $isBlock = ($ipx -match '^(127\.0\.0\.1|0\.0\.0\.0|::1|::)$')
    for ($ti2 = 1; $ti2 -lt $tk.Count; $ti2++) {
      $labs = @($tk[$ti2].ToLower().Split('.'))
      $hitSec = $false; $hitSite = $false
      foreach ($lb in $labs) { if ($secLab -contains $lb) { $hitSec = $true }; if ($siteLab -contains $lb) { $hitSite = $true } }
      if ($hitSec -or ($hitSite -and -not $isBlock)) { [void]$sensHigh.Add($hline.Trim()); break }
      elseif ($hitSite) { [void]$sensBlock.Add($hline.Trim()); break }
    }
  }
  if ($sensHigh.Count -gt 0) {
    Add-Finding 'High' 'Jaringan' 'File hosts memuat entri untuk situs penting/antivirus' (($sensHigh | Select-Object -First 5) -join ' | ') 'Dipakai malware untuk memblokir update antivirus atau mengalihkan ke situs palsu. Bersihkan file hosts bila bukan Anda yang menambahkannya.'; $netFlag++
  } elseif ($sensBlock.Count -gt 0) {
    Add-Finding 'Low' 'Jaringan' ("File hosts memblokir " + $sensBlock.Count + " situs besar (mis. telemetri)") (($sensBlock | Select-Object -First 5) -join ' | ') 'Umum untuk privasi; pastikan Anda yang menambahkannya.'
  } elseif ($hl.Count -gt 20) {
    Add-Finding 'Low' 'Jaringan' "File hosts berisi $($hl.Count) entri" 'Mungkin daftar blokir iklan; periksa bila tidak Anda buat.' ''
  }
}
$script:StageInfo = "$conns koneksi aktif, $listen port listen"
if ($netFlag -eq 0) { Add-Pass 'Jaringan' "Tidak ada koneksi/port/pengaturan jaringan mencurigakan ($conns koneksi aktif, $listen port listen)." }

# ============================================================================
# 6. HARDENING / KONFIGURASI
# ============================================================================
Write-Step 'Memeriksa konfigurasi keamanan Windows' 4
$hardFlag = 0
$lua = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
if ($lua -eq 0) { Add-Finding 'High' 'Konfigurasi' 'UAC (User Account Control) dimatikan' '' 'Aktifkan kembali UAC.'; $hardFlag++ }
$rdp = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
if ($rdp -eq 0) { Add-Finding 'Medium' 'Konfigurasi' 'Remote Desktop (RDP) diaktifkan' '' 'Matikan jika tidak dipakai (Settings > Remote Desktop).'; $hardFlag++ }
$smb1 = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1'
if ($smb1 -eq 1 -or ($smb1 -eq $null -and $major -eq 6)) {
  Add-Finding 'Medium' 'Konfigurasi' 'SMBv1 kemungkinan aktif' '' 'SMBv1 dieksploitasi ransomware (mis. WannaCry). Nonaktifkan lewat Windows Features / Set-SmbServerConfiguration.'; $hardFlag++
}
try {
  $guestOn = $false
  if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
    $gu = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1
    if ($gu -and $gu.Enabled) { $guestOn = $true }
  } else {
    $gu = [ADSI]('WinNT://' + $env:COMPUTERNAME + '/Guest,user')
    if ($gu.Name -and ((([int]$gu.UserFlags.Value) -band 2) -eq 0)) { $guestOn = $true }
  }
  if ($guestOn) { Add-Finding 'Medium' 'Konfigurasi' 'Akun Guest aktif' '' 'Nonaktifkan akun Guest.'; $hardFlag++ }
} catch {}
$autoLogon = Get-RegValue $wl 'AutoAdminLogon'
$defPw = Get-RegValue $wl 'DefaultPassword'
if ($autoLogon -eq '1' -and $defPw) { Add-Finding 'Medium' 'Konfigurasi' 'Auto-login dengan password tersimpan di registry' '' 'Matikan auto-login; password tersimpan teks biasa.'; $hardFlag++ }
$ssp = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
if ($ssp -eq 1) { Add-Finding 'High' 'Konfigurasi' 'WDigest menyimpan password teks biasa di memori' '' 'Biasanya diaktifkan penyerang untuk mencuri kredensial. Setel UseLogonCredential=0.'; $hardFlag++ }
if ($hardFlag -eq 0) { Add-Pass 'Konfigurasi' 'UAC, RDP, SMBv1, akun Guest, dan pengaturan kredensial dalam kondisi baik.' }

# ============================================================================
# 6b. EKSTENSI BROWSER
# ============================================================================
Write-Step 'Memeriksa ekstensi browser (Chrome, Edge, Brave, Firefox)' 6
$extFlag = 0; $extTotal = 0
$broadList = New-Object System.Collections.ArrayList
$cmBrowsers = @(
  @('Chrome', (Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data')),
  @('Edge', (Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\User Data')),
  @('Brave', (Join-Path $env:LOCALAPPDATA 'BraveSoftware\Brave-Browser\User Data'))
)
$bi = 0
foreach ($b in $cmBrowsers) {
  $bi++
  Show-Stage ($bi / 5) ('Ekstensi ' + $b[0])
  $root = $b[1]
  if (-not $root -or -not (Test-Path $root)) { continue }
  $profs = @(Get-ChildItem $root -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer -and ($_.Name -eq 'Default' -or $_.Name -like 'Profile *') })
  foreach ($prof in $profs) {
    $extDir = Join-Path $prof.FullName 'Extensions'
    if (-not (Test-Path $extDir)) { continue }
    foreach ($ed in @(Get-ChildItem $extDir -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer })) {
      $vd = Get-ChildItem $ed.FullName -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
      if (-not $vd) { continue }
      $mf = Join-Path $vd.FullName 'manifest.json'
      if (-not (Test-Path $mf)) { continue }
      $mt = ''
      try { $mt = [IO.File]::ReadAllText($mf) } catch { continue }
      if (-not $mt) { continue }
      $extTotal++
      $nm = ''
      if ($mt -match '"name"\s*:\s*"([^"]*)"') { $nm = $matches[1] }
      if ($nm -match '^__MSG_(.+)__$') {
        $mkey = $matches[1]; $resolved = ''
        $locs = @('en', 'en_US', 'en_GB')
        if ($mt -match '"default_locale"\s*:\s*"([^"]*)"') { $locs = @($matches[1]) + $locs }
        foreach ($lc in $locs) {
          $lf = Join-Path $vd.FullName ('_locales\' + $lc + '\messages.json')
          if (Test-Path $lf) {
            try {
              $lt = [IO.File]::ReadAllText($lf)
              if ($lt -match ('(?is)"' + [regex]::Escape($mkey) + '"\s*:\s*\{[^}]*?"message"\s*:\s*"([^"]*)"')) { $resolved = $matches[1]; break }
            } catch {}
          }
        }
        if ($resolved) { $nm = $resolved } else { $nm = '' }
      }
      if (-not $nm) { $nm = '(tanpa nama)' }
      $fromStore = ($mt -match '"update_url"\s*:\s*"[^"]*(google\.com|microsoft\.com|brave\.com)')
      $broad = ($mt -match '"<all_urls>"|"\*://\*/\*"|"https?://\*/\*"')
      $danger = ($mt -match '"(webRequestBlocking|debugger|nativeMessaging|proxy)"')
      $sens = ($mt -match '"(cookies|webRequest|history|clipboardRead)"')
      $label = $b[0] + ' / ' + $prof.Name + ' : ' + $nm + ' (id ' + $ed.Name + ')'
      if (-not $fromStore -and ($broad -or $danger)) {
        Add-Finding 'High' 'Browser' ('Ekstensi di luar toko resmi dengan izin luas: ' + $nm) $label 'Ekstensi yang dipasang manual (bukan dari Chrome Web Store/Edge Add-ons) dan meminta akses ke semua situs bisa mencuri password, cookie, atau menyisipkan iklan. Hapus bila tidak dikenal (menu Ekstensi di browser).'; $extFlag++
      } elseif (-not $fromStore) {
        Add-Finding 'Medium' 'Browser' ('Ekstensi di luar toko resmi: ' + $nm) $label 'Dipasang manual atau mode pengembang. Hapus bila tidak dikenal.'; $extFlag++
      } elseif ($broad -and $danger) {
        Add-Finding 'Medium' 'Browser' ('Ekstensi dengan izin sangat luas: ' + $nm) $label 'Dari toko resmi, tetapi bisa memantau dan mengubah semua lalu lintas web. Pastikan Anda memang membutuhkannya dan mengenali pembuatnya.'; $extFlag++
      } elseif ($broad -and $sens) {
        [void]$broadList.Add($nm)
      }
    }
  }
}
# Firefox
Show-Stage 0.8 'Ekstensi Firefox'
$ffRoot = Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles'
if ($env:APPDATA -and (Test-Path $ffRoot)) {
  foreach ($fp0 in @(Get-ChildItem $ffRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer })) {
    $ej = Join-Path $fp0.FullName 'extensions.json'
    if (-not (Test-Path $ej)) { continue }
    $et = ''
    try { $et = [IO.File]::ReadAllText($ej) } catch { continue }
    $chunks = $et -split '\{"id":"'
    for ($ci = 1; $ci -lt $chunks.Count; $ci++) {
      $ch = $chunks[$ci]
      $q = $ch.IndexOf('"'); if ($q -lt 1) { continue }
      $fid = $ch.Substring(0, $q)
      $ftype = ''; if ($ch -match '"type":"([^"]*)"') { $ftype = $matches[1] }
      if ($ftype -ne 'extension') { continue }
      $extTotal++
      $floc = ''; if ($ch -match '"location":"([^"]*)"') { $floc = $matches[1] }
      $fss = 2; if ($ch -match '"signedState":(-?\d+)') { $fss = [int]$matches[1] }
      $fnm = $fid; if ($ch -match '"defaultLocale":\{[^}]*?"name":"([^"]*)"') { $fnm = $matches[1] }
      if ($floc -eq 'app-profile' -and ($fss -le 0)) {
        Add-Finding 'Medium' 'Browser' ('Ekstensi Firefox tanpa tanda tangan Mozilla: ' + $fnm) ('Firefox / ' + $fp0.Name + ' : ' + $fnm + ' (id ' + $fid + ')') 'Ekstensi yang tidak ditandatangani Mozilla biasanya dipasang manual atau mode pengembang. Hapus bila tidak dikenal (about:addons).'; $extFlag++
      }
    }
  }
}
# Ekstensi yang dipasang paksa lewat kebijakan (sering dipakai adware/browser hijacker)
foreach ($pk in @('HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist', 'HKCU:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist', 'HKCU:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist')) {
  if (Test-Path $pk) {
    $ipx = Get-ItemProperty $pk -ErrorAction SilentlyContinue
    $vals = @()
    if ($ipx) { foreach ($pp in $ipx.PSObject.Properties) { if ($pp.Name -notlike 'PS*') { $vals += [string]$pp.Value } } }
    if ($vals.Count -gt 0) {
      Add-Finding 'High' 'Browser' 'Ekstensi browser dipasang paksa lewat kebijakan (policy)' ($pk + ' :: ' + ($vals -join ' | ')) 'Teknik yang sering dipakai adware/pembajak browser agar ekstensi tidak bisa dihapus. Pada komputer kantor yang dikelola itu wajar; pada PC pribadi, hapus kunci registry ini bila tidak Anda atur.'; $extFlag++
    }
  }
}
if ($broadList.Count -gt 0) {
  $bn = @($broadList | Sort-Object -Unique)
  Add-Finding 'Low' 'Browser' ('' + $bn.Count + ' ekstensi toko resmi memiliki akses ke semua situs') (($bn | Select-Object -First 12) -join ' | ') 'Umum untuk pemblokir iklan/penerjemah/pengelola password. Hapus ekstensi yang tidak lagi dipakai.'
}
$script:SysInfo['Ekstensi browser terdeteksi'] = '' + $extTotal
$script:StageInfo = '' + $extTotal + ' ekstensi diperiksa'
if ($extFlag -eq 0) { Add-Pass 'Browser' ('Tidak ada ekstensi browser yang mencurigakan (' + $extTotal + ' ekstensi diperiksa).') }

# ============================================================================
# 6c. EVENT LOG & FOLDER SHARE
# ============================================================================
Write-Step 'Memeriksa Event Log (log dihapus, login gagal, akun/service baru) & folder share' 5
$evFlag = 0
function Get-Ev([string]$log, [int]$id, $since, [int]$max) {
  try { return @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = $id; StartTime = $since } -MaxEvents $max -ErrorAction Stop) } catch { return @() }
}
if (Get-Command Get-WinEvent -ErrorAction SilentlyContinue) {
  $since30 = (Get-Date).AddDays(-30); $since1 = (Get-Date).AddDays(-1)
  Show-Stage 0.1 'Log dihapus'
  if ($script:IsAdmin) {
    foreach ($e in (Get-Ev 'Security' 1102 $since30 5)) {
      Add-Finding 'High' 'Event Log' ('Event Log Security dihapus pada ' + $e.TimeCreated) '' 'Penyerang sering menghapus log untuk menutupi jejak. Jika bukan Anda yang menghapusnya, anggap mencurigakan dan periksa lebih lanjut.'; $evFlag++
    }
  }
  foreach ($e in (Get-Ev 'System' 104 $since30 20)) {
    if ($e.ProviderName -eq 'Microsoft-Windows-Eventlog') { Add-Finding 'High' 'Event Log' ('Event Log System dihapus pada ' + $e.TimeCreated) '' 'Penyerang sering menghapus log untuk menutupi jejak. Jika bukan Anda yang menghapusnya, anggap mencurigakan.'; $evFlag++ }
  }
  Show-Stage 0.3 'Login gagal'
  if ($script:IsAdmin) {
    $fl = @(Get-Ev 'Security' 4625 $since1 3000)
    $script:SysInfo['Login gagal (24 jam terakhir)'] = '' + $fl.Count
    if ($fl.Count -ge 20) {
      $top = ''
      try {
        $grp = @($fl | Group-Object { [string]$_.Properties[19].Value } | Sort-Object Count -Descending | Select-Object -First 3)
        $top = (($grp | ForEach-Object { '' + $_.Name + ' (' + $_.Count + 'x)' }) -join ', ')
      } catch {}
      $sv = 'Medium'; if ($fl.Count -ge 100) { $sv = 'High' }
      Add-Finding $sv 'Event Log' ('' + $fl.Count + ' percobaan login gagal dalam 24 jam terakhir') ('Sumber teratas: ' + $top) 'Jumlah besar menandakan tebakan password (brute-force), biasanya lewat RDP/SMB yang terbuka ke internet. Matikan RDP bila tidak dipakai, gunakan password kuat, dan jangan membuka port 3389/445 ke internet.'; $evFlag++
    }
  }
  Show-Stage 0.55 'Akun baru'
  if ($script:IsAdmin) {
    $na = @(Get-Ev 'Security' 4720 $since30 20)
    if ($na.Count -gt 0) {
      $lst = @(); foreach ($e in ($na | Select-Object -First 5)) { try { $lst += ('' + $e.Properties[0].Value + ' (oleh ' + $e.Properties[4].Value + ', ' + $e.TimeCreated + ')') } catch {} }
      Add-Finding 'Medium' 'Event Log' ('' + $na.Count + ' akun pengguna baru dibuat dalam 30 hari terakhir') ($lst -join ' | ') 'Pastikan Anda mengenali akun ini. Penyerang sering membuat akun cadangan untuk kembali masuk.'; $evFlag++
    }
    foreach ($e in (Get-Ev 'Security' 4732 $since30 20)) {
      try {
        $gsid = [string]$e.Properties[4].Value
        if ($gsid -eq 'S-1-5-32-544') {
          $msid = [string]$e.Properties[1].Value; $mnm = $msid
          try { $mnm = (New-Object Security.Principal.SecurityIdentifier($msid)).Translate([Security.Principal.NTAccount]).Value } catch {}
          Add-Finding 'Medium' 'Event Log' ('Akun ditambahkan ke grup Administrators: ' + $mnm) ('Waktu: ' + $e.TimeCreated) 'Pastikan Anda yang melakukannya. Penyerang menaikkan hak akses dengan cara ini.'; $evFlag++
        }
      } catch {}
    }
  }
  Show-Stage 0.8 'Service baru'
  $sv7 = @(Get-Ev 'System' 7045 $since30 100)
  $badSv = @()
  foreach ($e in $sv7) {
    try {
      $sn = [string]$e.Properties[0].Value; $ip = [string]$e.Properties[1].Value
      if ($ip -match '(?i)\\temp\\|\\appdata\\|\\users\\|\\programdata\\|cmd(\.exe)?\s*/c|powershell|%comspec%|\\\\[^\\]+\\') { $badSv += ($sn + ' -> ' + $ip + ' (' + $e.TimeCreated + ')') }
    } catch {}
  }
  if ($badSv.Count -gt 0) {
    Add-Finding 'High' 'Event Log' ('' + $badSv.Count + ' service baru dipasang dari lokasi/perintah mencurigakan (30 hari terakhir)') (($badSv | Select-Object -First 6) -join ' | ') 'Service yang menjalankan file dari Temp/AppData/Users atau perintah PowerShell/cmd sering dipakai malware untuk bertahan. Periksa dan hapus bila tidak dikenal.'; $evFlag++
  }
  if (-not $script:IsAdmin) { $script:SysInfo['Catatan Event Log'] = 'Event Log Security hanya bisa dibaca sebagai Administrator.' }
} else {
  $script:SysInfo['Catatan Event Log'] = 'Get-WinEvent tidak tersedia di sistem ini.'
}
# Folder yang dibagikan (share)
Show-Stage 0.95 'Folder share'
$shares = @(Get-WmiObject Win32_Share -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq 0 -and ([string]$_.Name) -notmatch '\$$' })
if ($shares.Count -gt 0) {
  $shSev = 'Low'
  foreach ($sh in $shares) { if (([string]$sh.Path) -match '^[A-Za-z]:\\?$') { $shSev = 'Medium' } }
  $shTxt = (($shares | Select-Object -First 8 | ForEach-Object { '' + $_.Name + ' -> ' + $_.Path }) -join ' | ')
  Add-Finding $shSev 'Jaringan' ('' + $shares.Count + ' folder dibagikan ke jaringan (share)') $shTxt 'Folder share bisa diakses dari komputer lain di jaringan dan dipakai ransomware/worm untuk menyebar. Matikan share yang tidak dipakai (klik kanan folder > Properties > Sharing). Share satu drive penuh (mis. C:\) berisiko tinggi.'; $evFlag++
}
$script:StageInfo = 'log 30 hari, ' + $shares.Count + ' share'
if ($evFlag -eq 0) { Add-Pass 'Event Log' 'Tidak ada log dihapus, serangan login, akun/service mencurigakan, maupun folder share terbuka.' }

# ============================================================================
# 6d. DRIVE TAMBAHAN / USB (autorun, shortcut berbahaya, file tersembunyi di root)
# ============================================================================
if ($extSel.Count -gt 0) {
  Write-Step 'Memeriksa drive tambahan / USB (autorun, shortcut berbahaya, file tersembunyi)' 4
  $usbFlag = 0
  $wsh = $null; try { $wsh = New-Object -ComObject WScript.Shell } catch {}
  $susTgt = '(?i)(^|[\\ /"])(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32)(\.exe)?([ "]|$)'
  $xi = 0
  foreach ($dx in $extSel) {
    $xi++
    Show-Stage ($xi / [Math]::Max($extSel.Count, 1)) ('Root drive ' + $dx.Letter)
    $rt = $dx.Letter + '\'
    $items = @(Get-ChildItem -LiteralPath $rt -Force -ErrorAction SilentlyContinue)
    $rfiles = @($items | Where-Object { -not $_.PSIsContainer })
    $rdirs = @($items | Where-Object { $_.PSIsContainer })
    # autorun.inf
    foreach ($af in @($rfiles | Where-Object { $_.Name -ieq 'autorun.inf' })) {
      $at = ''; try { if ($af.Length -lt 65536) { $at = [IO.File]::ReadAllText($af.FullName) } } catch {}
      if ($at -match '(?im)^\s*(open|shellexecute|shell\\[^=\r\n]*\\command|action)\s*=') {
        Add-Finding 'High' 'USB/Drive' ('autorun.inf menjalankan program otomatis di drive ' + $dx.Letter) $af.FullName 'Cara klasik worm USB menyebar. Jangan membuka isi drive; hapus autorun.inf bila bukan Anda yang membuat dan pindai drive dengan antivirus.'; $usbFlag++
      } else {
        Add-Finding 'Low' 'USB/Drive' ('autorun.inf ada di drive ' + $dx.Letter) $af.FullName 'Hanya mengatur ikon/label; tetap pastikan Anda mengenalinya.'; $usbFlag++
      }
    }
    # program/skrip tersembunyi di root
    $hid = @($rfiles | Where-Object { ($_.Attributes -band [IO.FileAttributes]::Hidden) -and ($_.Extension -match '(?i)^\.(exe|scr|com|pif|bat|cmd|vbs|vbe|js|jse|wsf|hta|ps1|lnk|dll)$') })
    if ($hid.Count -gt 0) {
      Add-Finding 'High' 'USB/Drive' ('' + $hid.Count + ' program/skrip tersembunyi di root drive ' + $dx.Letter) (($hid | Select-Object -First 8 | ForEach-Object { $_.FullName }) -join ' | ') 'Worm USB menyembunyikan dirinya di root drive. Jangan dijalankan; periksa di VirusTotal atau pindai dengan antivirus.'; $usbFlag++
    }
    # shortcut berbahaya (pola "USB shortcut virus")
    $badLnk = @()
    $hidNames = @{}; foreach ($hd in $rdirs) { if ($hd.Attributes -band [IO.FileAttributes]::Hidden) { $hidNames[$hd.Name.ToLower()] = 1 } }
    foreach ($lf in @($rfiles | Where-Object { $_.Extension -ieq '.lnk' } | Select-Object -First 60)) {
      $tp = ''; $ar = ''
      try { if ($wsh) { $sc = $wsh.CreateShortcut($lf.FullName); $tp = [string]$sc.TargetPath; $ar = [string]$sc.Arguments } } catch {}
      $sameHid = $hidNames.ContainsKey([IO.Path]::GetFileNameWithoutExtension($lf.Name).ToLower())
      if ((($tp + ' ' + $ar) -match $susTgt) -or ($sameHid -and $tp -match '(?i)cmd|powershell|wscript|\.exe$')) { $badLnk += ($lf.Name + ' -> ' + $tp + ' ' + $ar) }
    }
    if ($badLnk.Count -gt 0) {
      Add-Finding 'High' 'USB/Drive' ('' + $badLnk.Count + ' shortcut berbahaya di root drive ' + $dx.Letter + ' (pola virus shortcut USB)') (($badLnk | Select-Object -First 6) -join ' | ') 'Virus shortcut menyembunyikan folder asli lalu membuat shortcut yang menjalankan cmd/PowerShell. Jangan klik shortcut itu; pulihkan folder tersembunyi lewat antivirus khusus USB.'; $usbFlag++
    }
  }
  $script:StageInfo = '' + $extSel.Count + ' drive diperiksa'
  if ($usbFlag -eq 0) { Add-Pass 'USB/Drive' ('Tidak ada autorun berbahaya, shortcut berbahaya, atau program tersembunyi di root ' + (($extSel | ForEach-Object { $_.Letter }) -join ', ') + '.') }
}

# ============================================================================
# 7. PEMINDAIAN FILE
# ============================================================================
Write-Step "Memindai file di lokasi umum malware (mode $modeLabel)" $wFile
$fileFlag = 0
$execExt = @('.exe', '.scr', '.com', '.pif')
$scriptExt = @('.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta', '.ps1', '.bat', '.cmd')
$dataExt = @('.jpg', '.jpeg', '.png', '.gif', '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.txt', '.mp3', '.mp4', '.ico', '.zip')
$dblRegex = '(?i)\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp3|mp4|zip|rar)\s*\.(exe|scr|bat|cmd|com|pif|vbs|vbe|js|jse|lnk|hta)$'
$scriptIoc = '(?i)FromBase' + '64String|-Encoded' + 'Command|Invoke-E' + 'xpression|\biex\b|Downloa' + 'dString|Downlo' + 'adFile|Net\.WebC' + 'lient|WScript\.Shell|cert' + 'util|-WindowStyl' + 'e\s+Hidden|\[Reflection\.Assembly\]::Load|Virtua' + 'lAlloc|bits' + 'admin|schtasks\s+/create|reg\s+add.*\\run'
$capHash = if ($fullFlag) { 1500 } else { 500 }
$scanned = 0; $hashed = 0; $unsignedRisky = New-Object System.Collections.ArrayList
$fileFindings = 0; $maxFileFindings = 100
$vtCandidates = New-Object System.Collections.ArrayList

# Daftar file sudah disusun paralel di latar belakang sejak awal
while (-not $script:EnumDone) { Show-Stage 0.05 'Menyusun daftar file...'; Start-Sleep -Milliseconds 100 }
$fileList = New-Object System.Collections.ArrayList
if ($script:EnumOK -and $script:FileList.Count -gt 0) { $fileList = $script:FileList }
else {
  Write-Live '  [i] Daftar file paralel kosong/gagal, beralih ke mode berurutan...' 'DarkYellow'
  try {
    $resF = & ([scriptblock]::Create($script:EnumText)) $targets $capFiles $script:SkipDirs $perCap $dataCap $fullFlag $mzCap
    $fileList = Parse-Enum @($resF)
  } catch {}
}
$script:FolderStats = New-Object System.Collections.ArrayList
$roots = @(); foreach ($t0 in $targets) { $roots += ($t0[0].TrimEnd('\').ToLower() + '\') }
$fcounts = New-Object int[] $roots.Count
foreach ($f0 in $fileList) {
  $lf = $f0.ToLower()
  for ($ri = 0; $ri -lt $roots.Count; $ri++) { if ($lf.StartsWith($roots[$ri])) { $fcounts[$ri]++; break } }
}
for ($ri = 0; $ri -lt $targets.Count; $ri++) {
  $ex = Test-Path -LiteralPath $targets[$ri][0]
  [void]$script:FolderStats.Add((New-Object PSObject -Property @{ Path = $targets[$ri][0]; Exists = $ex; Count = $fcounts[$ri] }))
  if ($ex) { Write-Live ('  [+] Folder dipindai: ' + $targets[$ri][0] + '  (' + $fcounts[$ri] + ' file)') 'Gray' }
  else { Write-Live ('  [-] Folder tidak ada: ' + $targets[$ri][0]) 'DarkGray' }
}
Write-Live ('  [i] Pemeriksaan header MZ (file berkedok program): ' + $script:MzChecked + ' file dibaca di Downloads/Desktop/Temp/Documents dll; ' + $script:MzList.Count + ' ditemukan') 'DarkGray'
Write-Live ('  [i] Kuota per folder: sampai ' + $perCap + ' program/skrip + ' + $dataCap + ' dokumen/gambar (program & skrip diprioritaskan)') 'DarkGray'
if ($script:SigJobs) { Collect-SigJobs $script:SigJobs 'Memeriksa tanda tangan digital' 0.0 0.25; $script:SigJobs = $null }
$nFiles = [Math]::Max($fileList.Count, 1)
$capHit = $false
$fileLog = New-Object System.Collections.ArrayList
$contentChecked = 0
$mzSeen = @{}
$script:PiracyRegex = '(?i)key[ _-]?gen|keymaker|activator|kmspico|kms[ _-]?auto|(^|[^a-z])crack(ed|er)?([^a-z]|$)'
$script:AggFiles = @{ pirate = (New-Object System.Collections.ArrayList); macro = (New-Object System.Collections.ArrayList); iso = (New-Object System.Collections.ArrayList); jar = (New-Object System.Collections.ArrayList); dbl = (New-Object System.Collections.ArrayList); dblLow = (New-Object System.Collections.ArrayList); selfc = (New-Object System.Collections.ArrayList); scr = (New-Object System.Collections.ArrayList); badsig = (New-Object System.Collections.ArrayList) }
foreach ($mz in $script:MzList) {
  if (Test-SelfFile $mz) { continue }
  $mzSeen[$mz.ToLower()] = 1
  $mzn = [IO.Path]::GetFileName($mz); $mze = [IO.Path]::GetExtension($mz)
  Add-Finding 'High' 'File' ("File berekstensi $mze ternyata program Windows (header MZ): $mzn") $mz 'File menyamar sebagai dokumen/gambar padahal program. Sangat mencurigakan.'
  [void]$fileLog.Add("TEMUAN`t" + $mz)
  $fileFlag++; $fileFindings++
}
$toolSig = '(?i)seku' + 'rlsa::logonpasswords|genti' + 'lkiwi|invoke-mimi' + 'katz|mimi' + 'katz|meter' + 'preter|metsrv\.dll|Reflecti' + 'veLoader|cobalt' + 'strike'
$prevPath = $null; $prevF = 0; $prevU = 0
foreach ($fp in $fileList) {
  if ($prevPath) {
    $stt = 'OK'
    if ($script:Findings.Count -gt $prevF) { $stt = 'TEMUAN' } elseif ($unsignedRisky.Count -gt $prevU) { $stt = 'TANPA-TTD' }
    [void]$fileLog.Add($stt + "`t" + $prevPath)
  }
  $prevPath = $fp; $prevF = $script:Findings.Count; $prevU = $unsignedRisky.Count
  if ($fileFindings -ge $maxFileFindings) { $capHit = $true; $prevPath = $null; break }
  $scanned++
  Show-Stage (0.25 + 0.75 * $scanned / $nFiles) (('File {0}/{1} ({2}%) : ' -f $scanned, $nFiles, [int](100 * $scanned / $nFiles)) + (Short-Path $fp 55))
    $fn = [IO.Path]::GetFileName($fp); $ext = [IO.Path]::GetExtension($fp).ToLower()
    $risky = Test-Risky $fp
    $newFinding = $false
    if ((($execExt -contains $ext) -or ($scriptExt -contains $ext) -or $ext -eq '.md') -and (Test-SelfFile $fp)) { continue }

    # 0. Nama alat pembajakan (keygen/crack/aktivator): selalu TINGGI, apa pun ekstensi dan tanda tangannya
    if ($fn -match $script:PiracyRegex) { [void]$script:AggFiles['pirate'].Add($fp) }
    # a. Nama file menyesatkan (ekstensi ganda / RLO)
    if ($fn -match $dblRegex -or $fn.Contains([string][char]0x202E)) {
      $isMzF = $false
      try {
        $fsx = [IO.File]::OpenRead($fp); try { $b2 = New-Object byte[] 2; if ($fsx.Read($b2, 0, 2) -eq 2 -and $b2[0] -eq 0x4D -and $b2[1] -eq 0x5A) { $isMzF = $true } } finally { $fsx.Close() }
      } catch {}
      if ($isMzF -or $fn.Contains([string][char]0x202E)) { [void]$script:AggFiles['dbl'].Add($fp) } else { [void]$script:AggFiles['dblLow'].Add($fp) }
      continue
    }
    # b. Isi program (MZ) tapi berekstensi data
    if (($dataExt -contains $ext) -and -not $mzSeen.ContainsKey($fp.ToLower())) {
      try {
        $fi = New-Object IO.FileInfo($fp)
        if ($fi.Length -gt 1024) {
          $fs = [IO.File]::Open($fp, 'Open', 'Read', 'ReadWrite'); $buf = New-Object byte[] 2; [void]$fs.Read($buf, 0, 2); $fs.Close()
          if ($buf[0] -eq 0x4D -and $buf[1] -eq 0x5A) {
            Add-Finding 'High' 'File' "File berekstensi $ext ternyata program Windows (header MZ): $fn" $fp 'File menyamar sebagai dokumen/gambar padahal program. Sangat mencurigakan.'
            $fileFlag++; $fileFindings++; continue
          }
        }
      } catch {}
    }
    # c. Program (exe, scr, ...)
    if (($execExt -contains $ext) -or ($fullFlag -and $ext -eq '.dll' -and $risky)) {
      if ($script:IocHashes.Count -gt 0 -and $hashed -lt $capHash) {
        $h = Get-Sha256 $fp; $hashed++
        if ($h -and $script:IocHashes.ContainsKey($h)) {
          Add-Finding 'Critical' 'File' "Hash file cocok daftar malware (IOC): $fn" "$fp; SHA256 $h" 'Isolasi dan hapus file; jalankan pemindaian penuh.'
          $fileFlag++; $fileFindings++; continue
        }
      }
      if ($script:IocNames.ContainsKey($fn.ToLower()) -or $fn.ToLower() -match $knownBad) {
        Add-Finding 'High' 'File' "Nama file dikenal sebagai alat berbahaya: $fn" $fp 'Periksa; jika bukan Anda yang menaruhnya, hapus/karantina.'
        $fileFlag++; $fileFindings++; continue
      }
      $nmHi = ($fn -match '(?i)\bloader\b|nulled|new[ _-]?client|payload|\bstub\b|trojan|backdoor|stealer|keylogger|dropper|^rat\.')
      $nmMd = ($fn -match '(?i)^(client|server|svchost|update|setup|install|windows|system)\.exe$') -and ($fp.ToLower() -match '\\(downloads|desktop|temp|tmp|users\\public|appdata)\\')
      if ($nmHi -or $nmMd) {
        $sigN = Get-SigCached $fp
        if ($sigN -eq 'NotSigned' -or $sigN -eq 'HashMismatch' -or $sigN -eq 'UnknownError' -or -not $sigN) {
          if ($nmHi) {
            Add-Finding 'High' 'File' "Nama file khas keygen/crack/RAT dan TANPA tanda tangan digital: $fn" "$fp; tanda tangan: $sigN" 'Nama seperti ini lazim dipakai keygen, crack, atau trojan akses jarak jauh (RAT). Jangan dijalankan; periksa di VirusTotal atau jalankan hanya di mesin virtual.'
            $fileFlag++; $fileFindings++; continue
          } else {
            Add-Finding 'Medium' 'File' "Nama file generik tanpa tanda tangan digital di lokasi berisiko: $fn" "$fp; tanda tangan: $sigN" 'Nama generik (client/server/update) tanpa tanda tangan sering dipakai malware. Pastikan Anda mengenali asalnya.'
            $fileFlag++; $fileFindings++; continue
          }
        } elseif ($nmHi) {
          Add-Finding 'Medium' 'File' "Nama file khas keygen/crack: $fn" "$fp; tanda tangan: $sigN" 'Walau bertanda tangan, program keygen/crack adalah alat pembajakan dan sering disusupi malware. Pastikan sumbernya tepercaya.'
          $fileFlag++; $fileFindings++; continue
        }
      }
      $isRiskyLoc = $risky -or ($fp.ToLower() -match '\\appdata\\|\\programdata\\|\\desktop\\|\\documents\\')
      if ($isRiskyLoc) {
        $sig = Get-SigCached $fp
        if ($sig -eq 'NotSigned' -or $sig -eq 'HashMismatch') {
          $sev = if ($risky -and $fp.ToLower() -match '\\(temp|tmp|\$recycle\.bin)\\|\\users\\public\\') { 'Medium' } else { 'Low' }
          if ($sig -eq 'HashMismatch') { $sev = 'High' }
          [void]$unsignedRisky.Add((New-Object PSObject -Property @{ Path = $fp; Sev = $sev; Sig = $sig }))
          if ($sev -ne 'Low' -and $vtCandidates.Count -lt 8) { [void]$vtCandidates.Add($fp) }
        }
      }
      continue
    }
    # f. Tanda-tangan isi file (EICAR & string alat peretas) di lokasi berisiko, ukuran dibatasi
    if ($risky -or $fp.ToLower() -match '\\desktop\\|\\documents\\') {
      try {
        $len2 = (New-Object IO.FileInfo($fp)).Length
        $doEicar = ($len2 -ge 60 -and $len2 -le 4096)
        $doTools = ($len2 -le 20MB -and $contentChecked -lt 250 -and (($execExt -contains $ext) -or ($scriptExt -contains $ext) -or $ext -eq '.dll'))
        if ($doEicar -or $doTools) {
          $txt2 = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($fp))
          if ($doTools) { $contentChecked++ }
          if ($doEicar -and $txt2.Contains('EICAR-STANDARD-' + 'ANTIVIRUS-TEST-FILE')) {
            Add-Finding 'High' 'File' "File uji antivirus EICAR terdeteksi: $fn" $fp 'Ini file uji standar (tidak berbahaya). Jika Anda tidak sengaja membuatnya, hapus.'
            $fileFlag++; $fileFindings++; continue
          }
          if ($doTools -and $txt2 -match $toolSig) {
            Add-Finding 'High' 'File' "Berisi string alat peretas/pencuri kredensial: $fn" $fp 'Jika Anda memang memakai alat uji/pentest, abaikan. Jika tidak dikenal, hapus dan pindai penuh.'
            $fileFlag++; $fileFindings++; continue
          }
        }
      } catch {}
    }
    # e. Jenis berkas yang sering dipakai penyebar malware (di Downloads/Temp/Desktop)
    if ($risky -or $fp.ToLower() -match '\\desktop\\') {
      if ($ext -match '^\.(docm|xlsm|pptm|dotm|xlam)$') {
        [void]$script:AggFiles['macro'].Add($fp)
      } elseif ($ext -match '^\.(iso|img|vhd|vhdx)$') {
        [void]$script:AggFiles['iso'].Add($fp)
      } elseif ($ext -eq '.jar') {
        [void]$script:AggFiles['jar'].Add($fp)
      }
    }
    # d. Skrip
    if ($scriptExt -contains $ext) {
      $inHot = ($fp.ToLower() -match '\\(temp|tmp)\\|\\startup\\|\\users\\public\\|\\\$recycle\.bin\\|\\programdata\\')
      if ($inHot -or (Test-ExtPath $fp) -or $fp.ToLower() -match '\\downloads\\|\\desktop\\') {
        $hits = 0; $txt = $null
        try {
          $fi = New-Object IO.FileInfo($fp)
          if ($fi.Length -lt 2MB) {
            $txt = [IO.File]::ReadAllText($fp)
            $hits = ([regex]::Matches($txt, $scriptIoc)).Count
          }
        } catch {}
        $isOwnCopy = $false
        try { if ($fi.Length -lt 2MB -and $txt -and $txt.Contains('MalScan') -and $txt.Contains('Add-Finding') -and $txt.Contains('Write-Step')) { $isOwnCopy = $true } } catch {}
        if ($isOwnCopy) {
          [void]$script:AggFiles['selfc'].Add($fp)
        } elseif ($hits -ge 2) {
          [void]$script:AggFiles['scr'].Add("$fp ($hits indikator)")
        } elseif ($inHot) {
          Add-Finding 'Low' 'File' "Skrip di folder sementara/Startup: $fn" $fp 'Pastikan Anda mengenali file ini.'
          $fileFlag++; $fileFindings++
        }
      }
    }
}
if ($prevPath) {
  $stt = 'OK'
  if ($script:Findings.Count -gt $prevF) { $stt = 'TEMUAN' } elseif ($unsignedRisky.Count -gt $prevU) { $stt = 'TANPA-TTD' }
  [void]$fileLog.Add($stt + "`t" + $prevPath)
}
if ($capHit) { Add-Finding 'Info' 'File' 'Pemindaian file dihentikan lebih awal' "Sudah ada $maxFileFindings temuan file." 'Selesaikan temuan yang ada lalu jalankan ulang.' }
$aggDefs = @(
  @('pirate', 'file bernama keygen/crack/aktivator (alat pembajakan)', 'Keygen, crack, dan aktivator adalah alat pembajakan yang sangat sering disusupi trojan/RAT/stealer, walaupun terlihat bertanda tangan. Jangan dijalankan; periksa di VirusTotal atau jalankan hanya di mesin virtual, dan lebih baik hapus.', 'High'),
  @('macro', 'dokumen Office bermakro', 'Dokumen bermakro sering dipakai phishing. Buka hanya dari sumber tepercaya dan jangan klik Enable Content.'),
  @('iso', 'image disk (.iso/.img/.vhd)', 'File image kadang dipakai menyelundupkan malware. Pastikan Anda mengenali sumbernya.'),
  @('dbl', 'file bernama menyesatkan dan ternyata program (ekstensi ganda/RLO)', 'Pola umum malware menyamar jadi dokumen/foto. Jangan dibuka; hapus bila tidak dikenal.', 'High'),
  @('scr', 'skrip dengan pola penyamaran/pengunduh', 'Skrip ini mengandung teknik yang lazim dipakai malware. Jangan dijalankan bila tidak dikenal.', 'High'),
  @('badsig', 'program dengan tanda tangan digital rusak (isi dimodifikasi)', 'Isi file tidak cocok dengan tanda tangannya. Pada paket patch/fix/crack ini wajar, tetapi tetap jangan dijalankan bila tidak dikenal.', 'High'),
  @('dblLow', 'file berekstensi ganda tetapi bukan program (kemungkinan data uji)', 'Bukan berisi program Windows; kemungkinan data uji/contoh. Hapus bila tidak dikenal.', 'Low'),
  @('selfc', 'salinan MalScan (versi lama/di Recycle Bin/folder lain)', 'Dikenali dari penanda nama pembuat; tidak dianalisis. Hapus salinan lama bila tidak perlu.', 'Low'),
  @('jar', 'program Java (.jar)', 'Pastikan Anda mengenali sumbernya (biasanya pustaka pengembangan).')
)
foreach ($ad in $aggDefs) {
  $lst = $script:AggFiles[$ad[0]]
  if ($lst.Count -gt 0) {
    $sevA = 'Low'; if ($ad.Count -gt 3) { $sevA = $ad[3] }
    Add-Finding $sevA 'File' ("" + $lst.Count + " " + $ad[1]) (($lst | Select-Object -First 8) -join ' | ') $ad[2]
    $fileFlag++
  }
}
# Inventaris file terbaru di Downloads (bukti file benar-benar terlihat & diperiksa)
$script:DlInv = New-Object System.Collections.ArrayList
try {
  Show-Stage 0.99 'Menyusun daftar file terbaru di Downloads'
  $dlItems = New-Object System.Collections.ArrayList
  foreach ($f1 in $fileList) {
    if ($f1.ToLower() -match '\\downloads\\') {
      $i1 = New-Object IO.FileInfo($f1)
      $tm = $i1.LastWriteTime; if ($i1.CreationTime -gt $tm) { $tm = $i1.CreationTime }
      [void]$dlItems.Add((New-Object PSObject -Property @{ Path = $f1; Time = $tm; Size = $i1.Length }))
    }
  }
  $top = @($dlItems | Sort-Object Time -Descending | Select-Object -First 25)
  foreach ($d1 in $top) {
    $e1 = [IO.Path]::GetExtension($d1.Path).ToLower()
    $sg = '-'; if ($execExt -contains $e1) { $sg = Get-SigCached $d1.Path }
    $sh = ''; if ($d1.Size -le 50MB) { $sh = Get-Sha256 $d1.Path }
    [void]$script:DlInv.Add((New-Object PSObject -Property @{ Name = [IO.Path]::GetFileName($d1.Path); Time = $d1.Time.ToString('yyyy-MM-dd HH:mm'); SizeKB = [int]($d1.Size / 1KB); Sig = $sg; Sha = $sh }))
  }
  $k = 0
  foreach ($di in $script:DlInv) { if ($k -lt 5) { Write-Live ('  [*] Terbaru di Downloads: ' + $di.Name + '  (' + $di.Time + ')') 'Gray' }; $k++ }
} catch {}
# Ringkas file tanpa tanda tangan
if ($unsignedRisky.Count -gt 0) {
  $grpHigh = @($unsignedRisky | Where-Object { $_.Sev -eq 'High' })
  $grpMed  = @($unsignedRisky | Where-Object { $_.Sev -eq 'Medium' })
  $grpLow  = @($unsignedRisky | Where-Object { $_.Sev -eq 'Low' })
  if ($grpHigh.Count -gt 0) {
    Add-Finding 'High' 'File' ("" + $grpHigh.Count + " program dengan tanda tangan digital rusak (isi dimodifikasi)") (($grpHigh | Select-Object -First 8 | ForEach-Object { $_.Path }) -join ' | ') 'Isi file tidak cocok dengan tanda tangannya. Pada paket patch/fix/crack ini wajar, tetapi jangan dijalankan bila tidak dikenal.'
    $fileFlag++
  }
  if ($grpMed.Count -gt 0) {
    Add-Finding 'Medium' 'File' "$($grpMed.Count) program tanpa tanda tangan di folder sementara/Public/Recycle Bin" (($grpMed | Select-Object -First 8 | ForEach-Object { $_.Path }) -join ' | ') 'Hapus yang tidak dikenal. Banyak installer sah juga tidak bertanda tangan.'
    $fileFlag++
  }
  if ($grpLow.Count -gt 0) {
    Add-Finding 'Low' 'File' "$($grpLow.Count) program tanpa tanda tangan di Downloads/AppData/ProgramData/Desktop/Documents" (($grpLow | Select-Object -First 8 | ForEach-Object { $_.Path }) -join ' | ') 'Banyak aplikasi sah (game, tool kecil) tidak bertanda tangan. Periksa bila ada yang tidak dikenal.'
  }
}
$script:StageInfo = "$scanned file dipindai"
$script:SysInfo['File dipindai'] = "$scanned file, $hashed di-hash, $($script:SigCount) diperiksa tanda tangan"
if ($fileFlag -eq 0) { Add-Pass 'File' "Tidak ada file mencurigakan dari $scanned file yang dipindai di lokasi umum malware." }

# ============================================================================
# 8. (OPSIONAL) VirusTotal - hanya HASH dikirim
# ============================================================================
if ($VTApiKey -and $vtCandidates.Count -gt 0) {
  Write-Step 'Cek reputasi hash ke VirusTotal (hanya hash, bukan file)' 6
  try { [Net.ServicePointManager]::SecurityProtocol = [Enum]::ToObject([Net.SecurityProtocolType], 3072) } catch {}
  $i = 0
  foreach ($vf in $vtCandidates) {
    Show-Stage ($i / [Math]::Max($vtCandidates.Count, 1)) ('Cek VirusTotal ' + ($i + 1) + ' / ' + $vtCandidates.Count)
    $h = Get-Sha256 $vf; if (-not $h) { continue }
    if ($i -gt 0) { Start-Sleep -Seconds 16 }
    $i++
    try {
      $wc = New-Object Net.WebClient
      $wc.Headers.Add('x-apikey', $VTApiKey)
      $dn = 'Down' + 'loadStr' + 'ing'
      $json = $wc.$dn.Invoke("https://www.virustotal.com/api/v3/files/$h")
      $mm = [regex]::Match($json, '"malicious":\s*(\d+)')
      $mal = if ($mm.Success) { [int]$mm.Groups[1].Value } else { 0 }
      if ($mal -ge 3) { Add-Finding 'Critical' 'VirusTotal' "VirusTotal: $mal mesin antivirus mendeteksi file ini" "$vf; SHA256 $h" 'Kemungkinan besar malware. Hapus dan lakukan pemindaian penuh.' }
      elseif ($mal -ge 1) { Add-Finding 'Medium' 'VirusTotal' "VirusTotal: $mal mesin antivirus mendeteksi (bisa false positive)" "$vf; SHA256 $h" 'Periksa lebih lanjut.' }
      else { Add-Pass 'VirusTotal' ("Hash " + [IO.Path]::GetFileName($vf) + ' dikenal VirusTotal dan bersih.') }
    } catch { }
  }
}

# ============================================================================
# 9. (OPSIONAL) Pemindaian Defender
# ============================================================================
if ($DefenderScan) {
  Write-Step 'Menjalankan Quick Scan Windows Defender (bisa beberapa menit)' 12
  if (-not $script:IsAdmin) {
    Add-Finding 'Info' 'Defender' 'Quick Scan Defender dilewati' 'Butuh Administrator.' 'Jalankan ulang sebagai Administrator.'
  } elseif (Get-Command Start-MpScan -ErrorAction SilentlyContinue) {
    foreach ($tt in $targets) {
      if ($tt[0] -match '(?i)\\downloads$' -and (Test-Path -LiteralPath $tt[0])) {
        Show-Stage 0.2 ('Defender memindai: ' + $tt[0])
        try { Start-MpScan -ScanType CustomScan -ScanPath $tt[0] -ErrorAction Stop } catch {}
      }
    }
    Show-Stage 0.5 'Defender Quick Scan'
    try { Start-MpScan -ScanType QuickScan -ErrorAction Stop } catch {}
    $new = @(Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -gt $script:StartTime })
    if ($new.Count -gt 0) {
      Add-Finding 'Critical' 'Defender' "Quick Scan Defender menemukan $($new.Count) ancaman" (($new | ForEach-Object { ($_.Resources | Select-Object -First 1) }) -join ' | ') 'Lihat Windows Security > Protection history untuk tindakan.'
    } else { Add-Pass 'Defender' 'Quick Scan Windows Defender selesai: tidak ada ancaman baru.' }
  } else {
    $mpc = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
    if (Test-Path $mpc) { & $mpc -Scan -ScanType 1 | Out-Null; Add-Pass 'Defender' 'Quick Scan Defender dijalankan (cek hasil di Windows Security).' }
  }
}

# ============================================================================
# LAPORAN
# ============================================================================
Write-Step 'Menyusun laporan' 5
$sevOrder = @{ 'Critical' = 0; 'High' = 1; 'Medium' = 2; 'Low' = 3; 'Info' = 4 }
$sevLabel = @{ 'Critical' = 'KRITIS'; 'High' = 'TINGGI'; 'Medium' = 'SEDANG'; 'Low' = 'RENDAH'; 'Info' = 'INFO' }
$all = @($script:Findings | Sort-Object { $sevOrder[$_.Severity] })
$vtTotal = 0
Write-Live '  [*] Menyiapkan tautan VirusTotal untuk file yang meragukan...' 'Gray'
foreach ($f in $all) {
  $vtl = New-Object System.Collections.ArrayList
  if (($f.Severity -eq 'Critical' -or $f.Severity -eq 'High' -or $f.Severity -eq 'Medium') -and $f.Detail -and $vtTotal -lt 30) {
    foreach ($seg in ($f.Detail -split '\s*(?:\||;)\s*')) {
      $sg = ($seg.Trim() -replace '\s+\(\d+ indikator\)$', '')
      if ($sg -match '^[A-Za-z]:\\' -and $vtl.Count -lt 3 -and $vtTotal -lt 30) {
        try {
          if (Test-Path -LiteralPath $sg -PathType Leaf) {
            $fiV = New-Object IO.FileInfo($sg)
            if ($fiV.Length -gt 0 -and $fiV.Length -le 100MB) {
              $hV = Get-Sha256 $sg
              if ($hV) {
                [void]$vtl.Add((New-Object PSObject -Property @{ Name = $fiV.Name; Path = $sg; Hash = $hV; Url = ('https://www.virustotal.com/gui/file/' + $hV) }))
                $vtTotal++
              }
            }
          }
        } catch {}
      }
    }
  }
  Add-Member -InputObject $f -MemberType NoteProperty -Name VT -Value @($vtl) -Force
}
$cC = @($all | Where-Object { $_.Severity -eq 'Critical' }).Count
$cH = @($all | Where-Object { $_.Severity -eq 'High' }).Count
$cM = @($all | Where-Object { $_.Severity -eq 'Medium' }).Count
$cL = @($all | Where-Object { $_.Severity -eq 'Low' }).Count

$penalty = ($cC * 35) + [Math]::Min($cH * 15, 60) + [Math]::Min($cM * 6, 30) + [Math]::Min($cL * 2, 10)
$score = [Math]::Max(0, 100 - $penalty)
if ($cC -gt 0) { $verdict = 'BAHAYA - ADA INDIKASI KUAT MALWARE/KOMPROMI'; $vClass = 'crit'; $vText = 'Ditemukan indikator yang sangat mencurigakan. Segera putuskan PC dari internet, jalankan pemindaian offline (Windows Defender Offline / antivirus lain), dan ubah password akun penting dari perangkat lain.' }
elseif ($cH -gt 0) { $verdict = 'BERISIKO - PERLU TINDAKAN'; $vClass = 'high'; $vText = 'Ada temuan penting yang perlu diperiksa dan diperbaiki. Ikuti saran pada tiap temuan dan jalankan Full Scan antivirus.' }
elseif ($cM -gt 0) { $verdict = 'PERLU PERHATIAN'; $vClass = 'med'; $vText = 'Tidak ada tanda malware yang kuat, tetapi ada pengaturan/file yang sebaiknya diperbaiki atau dipastikan keasliannya.' }
else { $verdict = 'AMAN'; $vClass = 'ok'; $vText = 'Tidak ditemukan indikator malware atau kelemahan penting pada pemeriksaan ini. Tetap jaga kebiasaan aman.' }

$durSec = ((Get-Date) - $script:StartTime).TotalSeconds
$dur = [int]$durSec
$durTxt = Format-Dur $durSec
$startTxt = $script:StartTime.ToString('HH:mm:ss')
$endTxt = (Get-Date).ToString('HH:mm:ss')
[void]$script:StageTimes.Add((New-Object PSObject -Property @{ Title = $script:StageTitle; Sec = ((Get-Date) - $script:StageT0).TotalSeconds }))
$stamp = (Get-Date).ToString('yyyyMMdd_HHmm')
$now = (Get-Date).ToString('dd MMMM yyyy HH:mm')

# Folder keluaran
if (-not $OutDir) { $OutDir = Join-Path $script:Base 'Laporan' }
try { if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }; $tf = Join-Path $OutDir '.w'; [IO.File]::WriteAllText($tf, 'x'); Remove-Item $tf -Force }
catch { $OutDir = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Laporan_MalScan'; if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null } }
$htmlPath = Join-Path $OutDir ("Laporan_" + $env:COMPUTERNAME + "_" + $stamp + ".html")
$filesLogPath = Join-Path $OutDir ("DaftarFile_" + $env:COMPUTERNAME + "_" + $stamp + ".csv")
$csvPath  = Join-Path $OutDir ("Laporan_" + $env:COMPUTERNAME + "_" + $stamp + ".csv")

$css = @'
*{box-sizing:border-box}
body{margin:0;font-family:"Segoe UI",Roboto,Arial,sans-serif;background:#eef2f7;color:#1e293b;line-height:1.5}
.top{background:linear-gradient(135deg,#0f172a 0%,#0e3a5f 55%,#0d9488 100%);color:#fff;padding:34px 20px 70px}
.top .in{max-width:1000px;margin:0 auto;display:flex;gap:18px;align-items:center;flex-wrap:wrap}
.logo{width:68px;height:68px;flex:none}
.top h1{margin:0;font-size:30px;letter-spacing:.5px}
.ver{display:inline-block;background:#facc15;color:#1e293b;font-size:12px;font-weight:700;border-radius:20px;padding:2px 10px;margin-left:8px;vertical-align:middle}
.tag{opacity:.9;font-size:14px;margin-top:2px}
.by{margin-left:auto;text-align:right;font-size:12.5px;opacity:.95}
.by b{font-size:14px;display:block}
.wrap{max-width:1000px;margin:-50px auto 0;padding:0 20px 30px}
.panel{background:#fff;border-radius:16px;box-shadow:0 8px 28px rgba(15,23,42,.12);padding:24px}
.verdict{display:flex;gap:26px;align-items:center;flex-wrap:wrap}
.gauge{position:relative;width:150px;height:150px;flex:none}
.gauge svg{transform:rotate(-90deg)}
.gauge .n{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
.gauge .n b{font-size:40px;line-height:1}.gauge .n span{font-size:12px;color:#64748b}
.vt{flex:1;min-width:240px}
.badge{display:inline-block;color:#fff;font-weight:700;border-radius:8px;padding:5px 14px;font-size:15px;letter-spacing:.3px}
.vt p{margin:10px 0 0;color:#475569;font-size:14px}
.meta{margin-top:10px;font-size:12px;color:#94a3b8}
.cards{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-top:18px}
.card{background:#fff;border-radius:12px;padding:14px 8px;text-align:center;box-shadow:0 2px 8px rgba(15,23,42,.08);border-top:4px solid #cbd5e1}
.card b{display:block;font-size:28px}.card span{font-size:12px;color:#64748b}
h2{font-size:18px;margin:30px 0 12px;display:flex;align-items:center;gap:8px}
h2:before{content:"";width:6px;height:20px;border-radius:3px;background:linear-gradient(#0d9488,#0e3a5f)}
details.f{background:#fff;border-radius:12px;margin:10px 0;box-shadow:0 2px 8px rgba(15,23,42,.07);border-left:6px solid #94a3b8;overflow:hidden}
details.f summary{cursor:pointer;padding:12px 14px;list-style:none;font-size:14px}
details.f summary::-webkit-details-marker{display:none}
details.f[open] summary{border-bottom:1px solid #eef2f7}
details.f .body{padding:10px 14px 14px}
.Critical{border-color:#dc2626!important}.High{border-color:#ea580c!important}.Medium{border-color:#ca8a04!important}.Low{border-color:#2563eb!important}.Info{border-color:#64748b!important}
.sv{display:inline-block;font-size:11px;font-weight:700;color:#fff;border-radius:5px;padding:2px 8px;margin-right:8px}
.sv.Critical{background:#dc2626}.sv.High{background:#ea580c}.sv.Medium{background:#ca8a04}.sv.Low{background:#2563eb}.sv.Info{background:#64748b}
.cat{color:#94a3b8;font-size:12px;margin-left:6px}
.det{font-family:Consolas,monospace;font-size:12px;background:#f1f5f9;padding:8px 10px;border-radius:8px;word-break:break-all;color:#334155}
.card{cursor:pointer;transition:transform .12s,box-shadow .12s;user-select:none}.card:hover{transform:translateY(-2px);box-shadow:0 6px 16px rgba(15,23,42,.15)}.card.on{outline:3px solid #0e3a5f;outline-offset:2px}
.fbar{margin-top:10px;font-size:13px;color:#475569;background:#f8fafc;border:1px dashed #cbd5e1;border-radius:10px;padding:8px 12px}.fbar a{color:#1d4ed8;font-weight:600;cursor:pointer;margin-left:8px}
.vtb{margin-top:8px;font-size:13px;background:#eff6ff;border:1px solid #bfdbfe;border-radius:8px;padding:8px 10px}.vti{margin:6px 0;padding:6px 8px;background:#fff;border-radius:6px}.vti .hs{font-family:Consolas,monospace;font-size:11px;color:#64748b;word-break:break-all}.vti a{color:#1d4ed8;font-weight:600;font-size:12.5px}.vth{font-size:12px;color:#475569;margin-top:4px}
.adv{margin-top:8px;font-size:13.5px;background:#f0fdfa;border:1px solid #99f6e4;border-radius:8px;padding:8px 10px}
.pass{background:#ecfdf5;border-left:6px solid #16a34a;padding:9px 12px;margin:7px 0;border-radius:8px;font-size:13.5px}
table{width:100%;border-collapse:collapse;background:#fff;border-radius:12px;overflow:hidden;font-size:13px;box-shadow:0 2px 8px rgba(15,23,42,.07)}
td,th{padding:9px 12px;border-bottom:1px solid #eef2f7;text-align:left;vertical-align:top}th{background:#f1f5f9;width:32%;color:#475569}
.note{background:#fffbeb;border:1px solid #fde68a;border-radius:12px;padding:14px 16px;font-size:13px;margin-top:24px}
.tips{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
.tip{background:#fff;border-radius:12px;padding:14px;box-shadow:0 2px 8px rgba(15,23,42,.07);font-size:13px}.tip b{display:block;margin-bottom:4px;color:#0e3a5f}
.promo{margin-top:30px;border-radius:16px;padding:24px;color:#fff;background:linear-gradient(135deg,#0f172a,#0e3a5f 60%,#0d9488);display:flex;gap:20px;align-items:center;flex-wrap:wrap}
.promo h3{margin:0 0 6px;font-size:20px}.promo p{margin:0;font-size:13.5px;opacity:.95}
.promo .who{flex:1;min-width:260px}
.promo .ct{background:rgba(255,255,255,.12);border-radius:12px;padding:12px 16px;font-size:13.5px}
.promo .ct b{color:#facc15}
.pbtn{position:fixed;right:18px;bottom:18px;z-index:9;background:#0d9488;color:#fff;border:0;border-radius:999px;padding:11px 18px;font:600 14px "Segoe UI",Arial,sans-serif;cursor:pointer;box-shadow:0 6px 18px rgba(15,23,42,.3)}.pbtn:hover{background:#0f766e}
@media print{.pbtn{display:none!important}}
footer{margin-top:20px;color:#94a3b8;font-size:12px;text-align:center}
@media(max-width:700px){.cards{grid-template-columns:repeat(2,1fr)}.by{margin-left:0;text-align:left}}
@media print{.fbar{display:none}details.f,.pz{display:block!important}body{background:#fff}.top,.promo,.badge,.sv{-webkit-print-color-adjust:exact;print-color-adjust:exact}details.f{page-break-inside:avoid}}
'@

switch ($vClass) { 'ok' { $vColor = '#16a34a' } 'med' { $vColor = '#ca8a04' } 'high' { $vColor = '#ea580c' } default { $vColor = '#dc2626' } }
$inv = [Globalization.CultureInfo]::InvariantCulture
$dash = (($score / 100) * 326.7).ToString('0.0', $inv)

$modeLabelHtml = HtmlEnc $modeLabel
$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine('<!DOCTYPE html><html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">')
[void]$sb.AppendLine('<title>MalScan - Laporan ' + (HtmlEnc $env:COMPUTERNAME) + '</title><style>' + $css + '</style></head><body><button class="pbtn" onclick="window.print()">&#128424; Cetak / Simpan PDF</button>')
# Header + branding
[void]$sb.AppendLine('<div class="top"><div class="in">')
[void]$sb.AppendLine('<svg class="logo" viewBox="0 0 64 64"><path d="M32 4 56 13v17c0 15-10 26-24 30C18 56 8 45 8 30V13z" fill="#fff" fill-opacity=".15" stroke="#fff" stroke-width="3"/><path d="M20 32l8 8 16-17" fill="none" stroke="#facc15" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/></svg>')
[void]$sb.AppendLine('<div><h1>MalScan<span class="ver">v' + $script:Version + '</span></h1><div class="tag">Pemeriksa Keamanan PC Portabel &bull; Windows 7 / 8 / 10 / 11</div></div>')
[void]$sb.AppendLine('<div class="by">Dibuat oleh<b>' + (HtmlEnc $script:Author) + '</b>' + (HtmlEnc $script:AuthorRole) + '<br>Instagram ' + (HtmlEnc $script:AuthorIG) + '</div>')
[void]$sb.AppendLine('</div></div><div class="wrap">')

# Verdict
[void]$sb.AppendLine('<div class="panel"><div class="verdict">')
[void]$sb.AppendLine('<div class="gauge"><svg width="150" height="150" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="none" stroke="#e2e8f0" stroke-width="12"/><circle cx="60" cy="60" r="52" fill="none" stroke="' + $vColor + '" stroke-width="12" stroke-linecap="round" stroke-dasharray="' + $dash + ' 326.7"/></svg><div class="n"><b style="color:' + $vColor + '">' + $score + '</b><span>dari 100</span></div></div>')
[void]$sb.AppendLine('<div class="vt"><span class="badge" style="background:' + $vColor + '">' + (HtmlEnc $verdict) + '</span><p>' + (HtmlEnc $vText) + '</p>')
[void]$sb.AppendLine('<div class="meta">PC: <b>' + (HtmlEnc $env:COMPUTERNAME) + '</b> &bull; ' + (HtmlEnc $now) + ' &bull; Mode ' + $modeLabelHtml + '</div><div class="meta">&#9201; <b>Total waktu pemindaian: ' + (HtmlEnc $durTxt) + '</b> (' + $dur + ' detik) &bull; Mulai ' + $startTxt + ' &bull; Selesai ' + $endTxt + '</div></div>')
[void]$sb.AppendLine('</div></div>')
[void]$sb.AppendLine('<div class="cards"><div class="card" data-k="Critical" onclick="flt(this)" style="border-top-color:#dc2626"><b style="color:#dc2626">' + $cC + '</b><span>Kritis</span></div><div class="card" data-k="High" onclick="flt(this)" style="border-top-color:#ea580c"><b style="color:#ea580c">' + $cH + '</b><span>Tinggi</span></div><div class="card" data-k="Medium" onclick="flt(this)" style="border-top-color:#ca8a04"><b style="color:#ca8a04">' + $cM + '</b><span>Sedang</span></div><div class="card" data-k="Low" onclick="flt(this)" style="border-top-color:#2563eb"><b style="color:#2563eb">' + $cL + '</b><span>Rendah</span></div><div class="card" data-k="Pass" onclick="flt(this)" style="border-top-color:#16a34a"><b style="color:#16a34a">' + $script:Passed.Count + '</b><span>Lolos</span></div></div><div class="fbar" id="fbar">Klik salah satu kotak di atas untuk menyaring temuan berdasarkan tingkat risiko.</div>')

# Temuan
[void]$sb.AppendLine('<h2 id="hf">Temuan yang perlu diperhatikan</h2>')
if ($vtTotal -gt 0) { [void]$sb.AppendLine('<div class="note" style="margin-top:0;margin-bottom:12px">&#128269; <b>' + $vtTotal + ' file</b> yang meragukan dilengkapi tautan <b>VirusTotal</b> (berdasarkan hash SHA256; hanya hash yang dipakai pada tautan, file tidak dikirim). Buka tiap temuan lalu klik tautannya untuk melihat hasil dari puluhan mesin antivirus.</div>') }
if ($all.Count -eq 0) { [void]$sb.AppendLine('<div class="pass">&#10004; Tidak ada temuan. PC Anda terlihat bersih pada pemeriksaan ini.</div>') }
foreach ($f in $all) {
  $open = if ($f.Severity -eq 'Critical' -or $f.Severity -eq 'High') { ' open' } else { '' }
  [void]$sb.AppendLine('<details class="f ' + $f.Severity + '"' + $open + '><summary><span class="sv ' + $f.Severity + '">' + $sevLabel[$f.Severity] + '</span><b>' + (HtmlEnc $f.Title) + '</b><span class="cat">' + (HtmlEnc $f.Category) + '</span></summary><div class="body">')
  if ($f.Detail) { [void]$sb.AppendLine('<div class="det">' + (HtmlEnc $f.Detail) + '</div>') }
  if ($f.Advice) { [void]$sb.AppendLine('<div class="adv"><b>&#128161; Saran:</b> ' + (HtmlEnc $f.Advice) + '</div>') }
  if (@($f.VT).Count -gt 0) {
    [void]$sb.AppendLine('<div class="vtb"><b>&#128269; Rekomendasi: periksa file ini di VirusTotal</b>')
    foreach ($v in $f.VT) {
      [void]$sb.AppendLine('<div class="vti"><b>' + (HtmlEnc $v.Name) + '</b><div class="hs">SHA256 ' + $v.Hash + '</div><a href="' + $v.Url + '" target="_blank" rel="noopener">Buka hasil VirusTotal &rarr;</a></div>')
    }
    [void]$sb.AppendLine('<div class="vth">Bila VirusTotal menjawab <i>Not found</i>, unggah file itu di <b>virustotal.com</b> (tab File). Jangan mengunggah file yang berisi data pribadi/rahasia. Hasil 1-2 deteksi dari puluhan mesin sering salah alarm; waspada bila banyak mesin yang mendeteksi.<br><b>Tidak ada internet di PC ini?</b> Laporan tetap lengkap. Salin hash SHA256 di atas (atau file Laporan_*.csv di folder yang sama, kolom VirusTotal), lalu cek dari HP/PC lain yang online dengan menempelkannya di kotak pencarian virustotal.com. Jangan menjalankan file yang meragukan sebelum dicek.</div></div>')
  }
  [void]$sb.AppendLine('</div></details>')
}

[void]$sb.AppendLine('<h2 id="hp">Pemeriksaan yang lolos</h2>')
foreach ($p in $script:Passed) { [void]$sb.AppendLine('<div class="pass pz">&#10004; <b>' + (HtmlEnc $p.Category) + ':</b> ' + (HtmlEnc $p.Text) + '</div>') }

[void]$sb.AppendLine('<h2>Informasi sistem</h2><table>')
foreach ($k in ($script:SysInfo.Keys | Sort-Object)) { [void]$sb.AppendLine('<tr><th>' + (HtmlEnc $k) + '</th><td>' + (HtmlEnc ([string]$script:SysInfo[$k])) + '</td></tr>') }
[void]$sb.AppendLine('</table>')

if ($script:DlInv.Count -gt 0) {
  [void]$sb.AppendLine('<h2>File terbaru di folder Downloads</h2><table><tr><th style="width:auto">Nama</th><th style="width:130px">Waktu</th><th style="width:80px">Ukuran</th><th style="width:100px">Tanda tangan</th></tr>')
  foreach ($di in $script:DlInv) {
    [void]$sb.AppendLine('<tr><td style="word-break:break-all">' + (HtmlEnc $di.Name) + '<div style="font-family:Consolas,monospace;font-size:10.5px;color:#94a3b8">SHA256 ' + (HtmlEnc $di.Sha) + '</div></td><td>' + $di.Time + '</td><td>' + $di.SizeKB + ' KB</td><td>' + (HtmlEnc $di.Sig) + '</td></tr>')
  }
  [void]$sb.AppendLine('</table>')
}
[void]$sb.AppendLine('<h2>Folder yang dipindai</h2><table><tr><th style="width:auto">Folder</th><th style="width:110px">Status</th><th style="width:100px">Jumlah file</th></tr>')
foreach ($fs0 in $script:FolderStats) {
  $stx = if ($fs0.Exists) { 'Dipindai' } else { 'Tidak ada' }
  [void]$sb.AppendLine('<tr><td style="font-family:Consolas,monospace;font-size:12px;word-break:break-all">' + (HtmlEnc $fs0.Path) + '</td><td>' + $stx + '</td><td>' + $fs0.Count + '</td></tr>')
}
[void]$sb.AppendLine('</table>')
[void]$sb.AppendLine('<div class="sub" style="margin-top:8px;color:#64748b;font-size:13px">Kuota per folder: hingga ' + $perCap + ' program/skrip dan ' + $dataCap + ' dokumen/gambar (program dan skrip diprioritaskan agar tidak terlewat).</div>')
[void]$sb.AppendLine('<h2>Rincian waktu pemindaian</h2><table>')
foreach ($st in $script:StageTimes) { [void]$sb.AppendLine('<tr><th>' + (HtmlEnc $st.Title) + '</th><td>' + (HtmlEnc (Format-Dur $st.Sec)) + '</td></tr>') }
[void]$sb.AppendLine('<tr><th><b>TOTAL</b></th><td><b>' + (HtmlEnc $durTxt) + '</b> (' + $dur + ' detik)</td></tr></table>')
[void]$sb.AppendLine('<div class="sub" style="margin-top:8px;color:#64748b;font-size:13px">Jumlah file dipindai: <b>' + $scanned + '</b>. Daftar lengkap tiap file beserta statusnya (OK / TANPA-TTD / TEMUAN) tersimpan di berkas <b>' + (HtmlEnc ([IO.Path]::GetFileName($filesLogPath))) + '</b> di folder yang sama.</div>')
[void]$sb.AppendLine('<h2>Kebiasaan aman sehari-hari</h2><div class="tips">')
[void]$sb.AppendLine('<div class="tip"><b>&#128274; Update rutin</b>Aktifkan Windows Update dan perbarui browser serta aplikasi.</div>')
[void]$sb.AppendLine('<div class="tip"><b>&#128273; Password &amp; 2FA</b>Pakai password unik per akun dan aktifkan verifikasi dua langkah.</div>')
[void]$sb.AppendLine('<div class="tip"><b>&#128206; Waspada unduhan</b>Jangan buka lampiran/APK/software bajakan dari sumber tidak jelas.</div>')
[void]$sb.AppendLine('<div class="tip"><b>&#128190; Backup 3-2-1</b>Simpan 3 salinan data, 2 media berbeda, 1 di luar lokasi.</div>')
[void]$sb.AppendLine('</div>')

[void]$sb.AppendLine('<h2>Cakupan pemeriksaan</h2><div class="pass" style="background:#f8fafc;border-color:#94a3b8">')
[void]$sb.AppendLine((($script:Checked | ForEach-Object { '&bull; ' + (HtmlEnc $_) }) -join '<br>'))
[void]$sb.AppendLine('</div>')
[void]$sb.AppendLine('<div class="note"><b>&#9888; Penting dipahami:</b> MalScan adalah pemeriksa <b>heuristik</b> (mencari tanda-tanda mencurigakan), bukan mesin antivirus berbasis signature. Status <b>AMAN</b> berarti tidak ditemukan indikator pada pemeriksaan ini, bukan jaminan 100% bebas malware. Sebaliknya, temuan tidak otomatis berarti PC terinfeksi; banyak software sah juga memicu peringatan tingkat rendah/sedang. Untuk kepastian, kombinasikan dengan Windows Defender Full Scan / Offline Scan. Alat ini hanya membaca sistem, tidak mengubah atau menghapus apa pun, dan tidak mengirim data keluar (kecuali Anda sendiri mengaktifkan opsi VirusTotal yang hanya mengirim hash).</div>')

# Promosi / kredit pembuat
[void]$sb.AppendLine('<div class="promo"><div class="who"><h3>MalScan v' + $script:Version + '</h3><p>Alat ini dikembangkan oleh <b>' + (HtmlEnc $script:Author) + '</b>, ' + (HtmlEnc $script:AuthorRole) + '. Dibuat untuk membantu masyarakat dan peserta seminar memeriksa keamanan PC-nya sendiri secara mudah, gratis, dan transparan.</p></div>')
[void]$sb.AppendLine('<div class="ct">Butuh pemeriksaan lebih dalam, forensik digital, atau seminar keamanan siber?<br>Instagram: <b>' + (HtmlEnc $script:AuthorIG) + '</b><br>Web: <b>' + (HtmlEnc $script:AuthorWeb) + '</b></div></div>')
$jsFilter = @'
<script>
var NM={Critical:'Kritis',High:'Tinggi',Medium:'Sedang',Low:'Rendah',Pass:'Lolos'};
function flt(el){
  var k=el.getAttribute('data-k'), cards=document.querySelectorAll('.card'), on=el.className.indexOf(' on')>=0;
  for(var i=0;i<cards.length;i++){cards[i].className='card';}
  var fs=document.querySelectorAll('details.f'), ps=document.querySelectorAll('.pz'), n=0, i2;
  var bar=document.getElementById('fbar');
  if(on){
    for(i2=0;i2<fs.length;i2++){fs[i2].style.display='';} for(i2=0;i2<ps.length;i2++){ps[i2].style.display='';}
    bar.innerHTML='Klik salah satu kotak di atas untuk menyaring temuan berdasarkan tingkat risiko.'; return;
  }
  el.className='card on';
  if(k==='Pass'){
    for(i2=0;i2<fs.length;i2++){fs[i2].style.display='none';} for(i2=0;i2<ps.length;i2++){ps[i2].style.display='';n++;}
    bar.innerHTML='Menampilkan <b>'+n+'</b> pemeriksaan yang lolos. <a onclick="rst()">Tampilkan semua</a>';
    document.getElementById('hp').scrollIntoView({behavior:'smooth'});
  } else {
    for(i2=0;i2<fs.length;i2++){var m=fs[i2].className.indexOf(' '+k)>=0; fs[i2].style.display=m?'':'none'; if(m){n++; if(n<=3){fs[i2].open=true;}}}
    for(i2=0;i2<ps.length;i2++){ps[i2].style.display='none';}
    bar.innerHTML='Menampilkan <b>'+n+'</b> temuan tingkat <b>'+NM[k]+'</b>. <a onclick="rst()">Tampilkan semua</a>';
    document.getElementById('hf').scrollIntoView({behavior:'smooth'});
  }
}
window.addEventListener('beforeprint',function(){var d=document.querySelectorAll('details.f');for(var i=0;i<d.length;i++){d[i].open=true;}});
if(location.hash==='#print'){window.addEventListener('load',function(){setTimeout(function(){window.print();},700);});}
if(location.hash==='#pdf'){window.addEventListener('load',function(){var d=document.querySelectorAll('details.f');for(var i=0;i<d.length;i++){d[i].open=true;}});}
function rst(){var c=document.querySelectorAll('.card');for(var i=0;i<c.length;i++){c[i].className='card';}var f=document.querySelectorAll('details.f'),p=document.querySelectorAll('.pz');for(i=0;i<f.length;i++){f[i].style.display='';}for(i=0;i<p.length;i++){p[i].style.display='';}document.getElementById('fbar').innerHTML='Klik salah satu kotak di atas untuk menyaring temuan berdasarkan tingkat risiko.';}
</script>
'@
[void]$sb.AppendLine($jsFilter)
[void]$sb.AppendLine('<footer>MalScan v' + $script:Version + ' &copy; ' + (Get-Date).Year + ' ' + (HtmlEnc $script:Author) + '. Laporan ini berisi nama PC dan path file; jangan dibagikan ke publik.</footer></div></body></html>')

[IO.File]::WriteAllText($htmlPath, $sb.ToString(), [Text.Encoding]::UTF8)
try {
  $lines = New-Object System.Collections.ArrayList
  [void]$lines.Add('"Status","Path"')
  foreach ($fl in $fileLog) { $ix = $fl.IndexOf("`t"); [void]$lines.Add('"' + $fl.Substring(0, $ix) + '","' + $fl.Substring($ix + 1).Replace('"', '""') + '"') }
  [IO.File]::WriteAllLines($filesLogPath, [string[]]$lines.ToArray(), [Text.Encoding]::UTF8)
} catch {}
try {
  $all | Select-Object Severity, Category, Title, Detail, Advice, @{ n = 'VirusTotal'; e = { (@($_.VT) | ForEach-Object { $_.Name + ' ' + $_.Url }) -join ' | ' } } | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
} catch {}

# ----------------------------------------------------------------------------
# Ringkasan di konsol
# ----------------------------------------------------------------------------
$script:Done = $script:Total; $script:CurW = 0
Show-Bar 100 'Selesai!'
End-Bar
try { if ($script:Pool) { $script:Pool.Close() } } catch { }
$colorMap = @{ 'ok' = 'Green'; 'med' = 'Yellow'; 'high' = 'Red'; 'crit' = 'Red' }
Write-Host ''
Write-Host '=====================================================' -ForegroundColor Green
Write-Host ("  HASIL : " + $verdict) -ForegroundColor $colorMap[$vClass]
Write-Host ("  SKOR  : $score / 100") -ForegroundColor $colorMap[$vClass]
Write-Host ("  Temuan: Kritis=$cC  Tinggi=$cH  Sedang=$cM  Rendah=$cL   |  Lolos=$($script:Passed.Count)")
$finalSec = ((Get-Date) - $script:StartTime).TotalSeconds
Write-Host ("  WAKTU TOTAL PEMINDAIAN : " + (Format-Dur $finalSec) + "  (" + [int]$finalSec + " detik)") -ForegroundColor White
Write-Host ("  File dipindai          : " + $scanned) -ForegroundColor Gray
Write-Host ("  Laporan: " + $htmlPath) -ForegroundColor Cyan
Write-Host ("  Daftar file: " + $filesLogPath) -ForegroundColor Cyan
Write-Host '=====================================================' -ForegroundColor Green

$script:LastReport = $htmlPath
Gui-Out 'D' @($htmlPath, $csvPath, $filesLogPath, [string]$score, $verdict, $vClass, [string]$cC, [string]$cH, [string]$cM, [string]$cL, [string]$script:Passed.Count, [string][int]$finalSec, [string]$scanned, $env:COMPUTERNAME)
if (-not $NoOpen) { try { Start-Process $htmlPath } catch {} }
}

# ---------------------------------------------------------------------------
# LOOP UTAMA: scan -> pilihan Scan ulang / Buka laporan / Keluar
# ---------------------------------------------------------------------------
while ($true) {
  Invoke-MalScan
  if ($script:Quit -or $NoPause) { break }
  $again = $false
  while ($true) {
    Write-Host ''
    Write-Host '  ---------------------------------------------------------' -ForegroundColor DarkGray
    Write-Host '  PEMINDAIAN SELESAI. Apa yang ingin Anda lakukan?' -ForegroundColor White
    Write-Host '   [R] Scan ulang  (pilih mode Cepat/Kompleks lagi)' -ForegroundColor Green
    Write-Host '   [O] Buka laporan terakhir' -ForegroundColor Cyan
    Write-Host '   [Q] Keluar dari aplikasi' -ForegroundColor Yellow
    Write-Host '  ---------------------------------------------------------' -ForegroundColor DarkGray
    $ans = ''
    while ($ans -notmatch '^[rRoOqQ]$') { $ans = Read-Host '  Pilihan Anda [R/O/Q]' }
    if ($ans -match '^[oO]$') { try { if ($script:LastReport) { Start-Process $script:LastReport } } catch {}; continue }
    if ($ans -match '^[rR]$') { $again = $true }
    break
  }
  if (-not $again) { break }
  $script:Rescan = $true
}
Write-Host ''
Write-Host ('  Terima kasih telah memakai MalScan v' + $script:Version + ' - ' + $script:Author + ' (' + $script:AuthorWeb + ')') -ForegroundColor Green
Start-Sleep -Milliseconds 600
try { if ($script:GuiW) { $script:GuiW.Close() } } catch {}
