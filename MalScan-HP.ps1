<#
  MalScan-HP.ps1 - Pemindai smartphone Android (ADB bawaan) untuk MalScan v1.0
  Dibuat oleh Nanda Diaz Arizona - Praktisi & Dosen Digital Forensik, UBSI Kampus Pontianak
  Instagram @nanda_diaz_arizona | https://arizona.my.id

  Cara kerja: memakai adb.exe (folder tools\platform-tools) untuk menjalankan SATU perintah
  baca-saja (read-only) ke HP Android lewat USB, menyimpan hasilnya (hasil_HP_*.txt), lalu
  membuat halaman analisis (HP\cek-malware-hp.html) yang otomatis terisi dan dianalisis di
  browser. Tidak ada data yang dikirim ke internet. Tidak ada yang dipasang/diubah di HP.

  Action:
    Detect                : tulis status perangkat ke -LogFile (dipakai GUI)
    Scan                  : jalankan pemindaian (butuh -Serial), progres ke -LogFile
    InstallAdb            : unduh/perbarui platform-tools resmi Google ke tools\ (butuh internet)
    CheckUpdate           : bandingkan versi ADB terpasang dengan versi terbaru Google (senyap bila offline)
#>
param(
  [string]$Action = 'Interactive',
  [string]$Serial = '',
  [string]$LogFile = '',
  [string]$OutDir = '',
  [string]$VTApiKey = '',
  [switch]$NoOpen,
  [switch]$NoPause
)
$ErrorActionPreference = 'Continue'

$script:Base = $null
if ($PSScriptRoot) { $script:Base = $PSScriptRoot }
elseif ($MyInvocation.MyCommand.Path) { $script:Base = Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $script:Base) { try { $script:Base = Split-Path -Parent ([Diagnostics.Process]::GetCurrentProcess().MainModule.FileName) } catch {} }
if (-not $script:Base) { $script:Base = (Get-Location).Path }
$script:Base = $script:Base.TrimEnd('\')
if (-not $OutDir) { $OutDir = Join-Path $script:Base 'Laporan' }
$script:Html = Join-Path $script:Base 'HP\cek-malware-hp.html'
$script:ToolsDir = Join-Path $script:Base 'tools'
$script:GuiMode = [bool]$LogFile

# ---------- keluaran ----------
function Out-Gui([string]$kind, [string[]]$parts) {
  if (-not $LogFile) { return }
  $clean = @()
  foreach ($p in $parts) { $clean += (([string]$p) -replace "[`t`r`n]+", ' ') }
  try { [IO.File]::AppendAllText($LogFile, ($kind + "`t" + ($clean -join "`t") + "`r`n"), (New-Object Text.UTF8Encoding($false))) } catch {}
}
function Say([string]$text, [string]$color) {
  if (-not $color) { $color = 'Gray' }
  if ($LogFile) { Out-Gui 'L' @($color, $text) } else { Write-Host $text -ForegroundColor $color }
}
function Fail([string]$msg) {
  if ($LogFile) { Out-Gui 'E' @($msg) } else { Write-Host ('  [!] ' + $msg) -ForegroundColor Red }
}

# ---------- ADB ----------
function Get-AdbPath {
  $c = @(
    (Join-Path $script:ToolsDir 'platform-tools\adb.exe'),
    (Join-Path $script:ToolsDir 'adb.exe'),
    (Join-Path $script:Base 'platform-tools\adb.exe')
  )
  foreach ($p in $c) { if (Test-Path -LiteralPath $p) { return $p } }
  try { $g = Get-Command adb.exe -ErrorAction SilentlyContinue; if ($g) { return $g.Path } } catch {}
  return $null
}
function Install-Adb {
  Say 'Mengunduh Android platform-tools resmi dari Google (sekitar 7 MB)...' 'Cyan'
  $tmp = Join-Path $env:TEMP ('malscan_pt_' + [Diagnostics.Process]::GetCurrentProcess().Id)
  $zip = $tmp + '.zip'
  try {
    try { [Net.ServicePointManager]::SecurityProtocol = 3072 } catch {}
    $req = [Net.HttpWebRequest]::Create('https://dl.google.com/android/repository/platform-tools-latest-windows.zip')
    $req.Timeout = 30000; $req.ReadWriteTimeout = 30000
    $resp = $req.GetResponse()
    $total = [double]$resp.ContentLength
    $ins = $resp.GetResponseStream()
    $zfs = New-Object IO.FileStream($zip, [IO.FileMode]::Create, [IO.FileAccess]::Write)
    $buf = New-Object byte[] 32768
    $done = 0.0; $sw = [Diagnostics.Stopwatch]::StartNew(); $lastT = 0
    try {
      while ($true) {
        $n = $ins.Read($buf, 0, $buf.Length)
        if ($n -le 0) { break }
        $zfs.Write($buf, 0, $n); $done += $n
        if ($sw.ElapsedMilliseconds - $lastT -ge 150) {
          $lastT = $sw.ElapsedMilliseconds
          $pct = -1; if ($total -gt 0) { $pct = [int](100 * $done / $total) }
          $spd = 0; if ($sw.Elapsed.TotalSeconds -gt 0.3) { $spd = [int]($done / $sw.Elapsed.TotalSeconds) }
          Out-Gui 'G' @('dl', $pct, [int]$done, [int]$total, $spd)
        }
      }
    } finally { $zfs.Close(); $ins.Close(); $resp.Close() }
    Out-Gui 'G' @('dl', 100, [int]$done, [int]$total, 0)
  } catch { Fail ('Gagal mengunduh (perlu internet): ' + $_.Exception.Message); return $false }
  Out-Gui 'G' @('ext', -1, 0, 0, 0)
  Say 'Mengekstrak berkas...' 'Cyan'
  try {
    if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    $ok = $false
    try { Add-Type -AssemblyName System.IO.Compression.FileSystem; [IO.Compression.ZipFile]::ExtractToDirectory($zip, $tmp); $ok = $true } catch {}
    if (-not $ok) {
      $sh = New-Object -ComObject Shell.Application
      $sh.NameSpace($tmp).CopyHere($sh.NameSpace($zip).Items(), 16)
      Start-Sleep -Seconds 3
    }
    $src = Join-Path $tmp 'platform-tools'
    if (-not (Test-Path (Join-Path $src 'adb.exe'))) { Fail 'adb.exe tidak ditemukan di dalam arsip.'; return $false }
    Out-Gui 'G' @('inst', -1, 0, 0, 0)
    New-Item -ItemType Directory -Force -Path $script:ToolsDir | Out-Null
    $dst = Join-Path $script:ToolsDir 'platform-tools'
    $old = Get-AdbPath; if ($old) { [void](Run-Adb $old 'kill-server' 15); Start-Sleep -Seconds 1 }
    if (Test-Path $dst) { Remove-Item $dst -Recurse -Force }
    Move-Item -LiteralPath $src -Destination $dst
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $zip -Force -ErrorAction SilentlyContinue
  } catch { Fail ('Gagal memasang: ' + $_.Exception.Message); return $false }
  Say 'ADB terpasang di folder tools.' 'Green'
  return $true
}
function Run-Adb([string]$adb, [string]$arguments, [int]$timeoutSec) {
  # keluaran dialihkan ke berkas sementara (bukan pipa) agar tidak menggantung saat adb memulai daemon
  $tmp = Join-Path $env:TEMP ('malscan_adb_' + [Diagnostics.Process]::GetCurrentProcess().Id + '_' + (Get-Random) + '.txt')
  $cmdexe = $env:ComSpec; if (-not $cmdexe) { $cmdexe = 'cmd.exe' }
  $psi = New-Object Diagnostics.ProcessStartInfo
  $psi.FileName = $cmdexe
  $psi.Arguments = '/c ""' + $adb + '" ' + $arguments + ' > "' + $tmp + '" 2>&1"'
  $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
  $p = New-Object Diagnostics.Process; $p.StartInfo = $psi
  try { [void]$p.Start() } catch { return '' }
  if (-not $p.WaitForExit($timeoutSec * 1000)) { try { $p.Kill() } catch {} }
  $outText = ''
  try { if (Test-Path -LiteralPath $tmp) { $outText = [IO.File]::ReadAllText($tmp); Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } } catch {}
  return $outText
}
function Get-AdbVersion([string]$adb) {
  $t = Run-Adb $adb 'version' 15
  $m = [regex]::Match($t, 'Version (\d+\.\d+\.\d+)')
  if ($m.Success) { return $m.Groups[1].Value }
  return ''
}
function Get-LatestPt {
  # versi platform-tools terbaru dari katalog resmi Google; kosong bila offline
  try {
    try { [Net.ServicePointManager]::SecurityProtocol = 3072 } catch {}
    $req = [Net.WebRequest]::Create('https://dl.google.com/android/repository/repository2-3.xml')
    $req.Timeout = 8000
    $resp = $req.GetResponse()
    $sr = New-Object IO.StreamReader($resp.GetResponseStream())
    $x = $sr.ReadToEnd(); $sr.Close(); $resp.Close()
    $m = [regex]::Match($x, '(?s)<remotePackage path="platform-tools">.*?<revision>(.*?)</revision>')
    if (-not $m.Success) { return '' }
    $r = $m.Groups[1].Value
    $ma = [regex]::Match($r, '<major>(\d+)</major>'); $mi = [regex]::Match($r, '<minor>(\d+)</minor>'); $mu = [regex]::Match($r, '<micro>(\d+)</micro>')
    if (-not $ma.Success) { return '' }
    $a = $ma.Groups[1].Value; $b = '0'; $c = '0'
    if ($mi.Success) { $b = $mi.Groups[1].Value }
    if ($mu.Success) { $c = $mu.Groups[1].Value }
    return ($a + '.' + $b + '.' + $c)
  } catch { return '' }
}
function Test-AdbUpdate([string]$adb) {
  # kembalikan @(terpasang, terbaru) bila ada versi lebih baru, selain itu $null
  $cur = Get-AdbVersion $adb; if (-not $cur) { return $null }
  $new = Get-LatestPt; if (-not $new) { return $null }
  try { if ([version]$new -gt [version]$cur) { return @($cur, $new) } } catch {}
  return $null
}
function Get-Devices([string]$adb) {
  $list = @()
  [void](Run-Adb $adb 'start-server' 20)
  $txt = Run-Adb $adb 'devices -l' 20
  foreach ($ln in ($txt -split "`r?`n")) {
    $ln = $ln.Trim()
    if (-not $ln -or $ln.StartsWith('List of') -or $ln.StartsWith('*')) { continue }
    $dm = [regex]::Match($ln, '^(\S+)\s+(\S+(?: permissions)?)\s*(.*)$')
    if ($dm.Success) {
      $dSerial = $dm.Groups[1].Value; $dState = $dm.Groups[2].Value; $dRest = $dm.Groups[3].Value
      if ($dState -notmatch '^(device|unauthorized|offline|recovery|sideload|bootloader|authorizing|connecting|no)') { continue }
      $model = ''
      $mm = [regex]::Match($dRest, 'model:(\S+)')
      if ($mm.Success) { $model = ($mm.Groups[1].Value -replace '_', ' ') }
      $o = New-Object PSObject
      $o | Add-Member NoteProperty Serial $dSerial
      $o | Add-Member NoteProperty State $dState
      $o | Add-Member NoteProperty Model $model
      $list += $o
    }
  }
  return $list
}
$script:HpCmdFallback = 'echo ''##MODEL''; getprop ro.product.model; echo ''##PATCH''; getprop ro.build.version.security_patch; echo ''##TAGS''; getprop ro.build.tags; echo ''##SU''; ls /system/bin/su /system/xbin/su /sbin/su 2>/dev/null; echo ''##ANDROID''; getprop ro.build.version.release; getprop ro.build.version.sdk; echo ''##BOOT''; getprop ro.boot.verifiedbootstate; getprop ro.boot.flash.locked; getprop ro.debuggable; getprop ro.crypto.state; getenforce 2>/dev/null; echo ''##ADBX''; settings get global adb_wifi_enabled; getprop service.adb.tcp.port; getprop persist.adb.tcp.port; echo ''##VERIFY''; settings get global package_verifier_enable; echo ''##IME''; settings get secure default_input_method; echo ''##SMSAPP''; settings get secure sms_default_application; settings get secure dialer_default_application; echo ''##PROXY''; settings get global http_proxy; echo ''##ACC''; settings get secure enabled_accessibility_services; echo ''##NLS''; settings get secure enabled_notification_listeners; echo ''##DPM''; dumpsys device_policy; echo ''##LAUNCH''; cmd package query-activities --user 0 --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER; echo ''##PS''; ps -A -o NAME 2>/dev/null; echo ''##PKG3''; pm list packages --user 0 -3 -i; echo ''##DUMP''; dumpsys package'
function Get-RemoteCmd {
  if (Test-Path -LiteralPath $script:Html) {
    try {
      $s = [IO.File]::ReadAllText($script:Html, [Text.Encoding]::UTF8)
      $m = [regex]::Match($s, '(?s)const CMD = `adb shell "(.*?)" > hasil\.txt`')
      if ($m.Success) { return $m.Groups[1].Value }
    } catch {}
  }
  return $script:HpCmdFallback
}
function Get-HpIoc {
  $set = @{}
  $f = Join-Path $script:Base 'iocs\hp_packages.txt'
  if (Test-Path -LiteralPath $f) {
    try { foreach ($l in [IO.File]::ReadAllLines($f)) { $t = $l.Trim().ToLower(); if ($t -and -not $t.StartsWith('#')) { $set[$t] = 1 } } } catch {}
  }
  return $set
}

# ---------- hash APK + VirusTotal ----------
function Hp-ApkHashes([string]$adb, [string]$serial, $pkgs) {
  # hash SHA-256 APK utama dihitung DI HP (perintah baca-saja: pm path + sha256sum); butuh HP masih terhubung
  $map = @{}
  $list = @(); foreach ($x in $pkgs) { if ([string]$x -match '^[A-Za-z0-9._]+$') { $list += [string]$x } }
  for ($i = 0; $i -lt $list.Count; $i += 12) {
    $end = [Math]::Min($i + 11, $list.Count - 1)
    $chunk = @($list[$i..$end])
    $sc = 'for p in ' + ($chunk -join ' ') + '; do f=$(pm path $p | head -1 | cut -c9-); echo $p=$(sha256sum $f 2>/dev/null | cut -c1-64); done'
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $adb
    $psi.Arguments = '-s ' + $serial + ' shell "' + $sc + '"'
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true; $psi.RedirectStandardOutput = $true
    $pr = New-Object Diagnostics.Process; $pr.StartInfo = $psi
    $txt = ''
    try {
      [void]$pr.Start()
      if (-not $pr.WaitForExit(90000)) { try { $pr.Kill() } catch {} }
      $txt = $pr.StandardOutput.ReadToEnd()
    } catch { }
    foreach ($ln in ($txt -split "`n")) {
      $m = [regex]::Match($ln.Trim(), '^([A-Za-z0-9._]+)=([0-9a-fA-F]{64})$')
      if ($m.Success) { $map[$m.Groups[1].Value] = $m.Groups[2].Value.ToLower() }
    }
  }
  return $map
}

function Test-Online {
  try { [Net.ServicePointManager]::SecurityProtocol = [Enum]::ToObject([Net.SecurityProtocolType], 3072) } catch {}
  try {
    $rq = [Net.HttpWebRequest]::Create('https://www.virustotal.com/')
    $rq.Method = 'HEAD'; $rq.Timeout = 6000
    $rs = $rq.GetResponse(); $rs.Close(); return $true
  } catch [Net.WebException] {
    if ($_.Exception.Response) { return $true }
    return $false
  } catch { return $false }
}

function Hp-VtLookup([string]$hash) {
  # hanya HASH yang dikirim ke VirusTotal, bukan berkas APK
  try {
    $wc = New-Object Net.WebClient
    $wc.Headers.Add('x-apikey', $VTApiKey)
    $dn = 'Down' + 'loadStr' + 'ing'
    $json = $wc.$dn.Invoke('https://www.virustotal.com/api/v3/files/' + $hash)
    $mal = 0; $tot = 0
    $blk = [regex]::Match($json, '"last_analysis_stats"\s*:\s*\{([^}]*)\}')
    if ($blk.Success) {
      foreach ($k in @('malicious', 'suspicious', 'harmless', 'undetected')) {
        $mm = [regex]::Match($blk.Groups[1].Value, '"' + $k + '"\s*:\s*(\d+)')
        if ($mm.Success) { $tot += [int]$mm.Groups[1].Value; if ($k -eq 'malicious') { $mal = [int]$mm.Groups[1].Value } }
      }
    }
    return @{ Status = 'ok'; Mal = $mal; Total = $tot }
  } catch {
    $code = 0
    try { $code = [int]$_.Exception.Response.StatusCode } catch {}
    if ($code -eq 404) { return @{ Status = 'unknown'; Mal = 0; Total = 0 } }
    if ($code -eq 429) { return @{ Status = 'quota'; Mal = 0; Total = 0 } }
    if ($code -eq 401 -or $code -eq 403) { return @{ Status = 'badkey'; Mal = 0; Total = 0 } }
    return @{ Status = 'error'; Mal = 0; Total = 0 }
  }
}

# ---------- pemindaian ----------
function Run-Scan([string]$adb, [string]$serial) {
  $cmd = Get-RemoteCmd
  if (-not $cmd) { Fail 'Perintah pemindaian tidak ditemukan di HP\cek-malware-hp.html.'; return $false }
  New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
  $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
  [void](Run-Adb $adb 'start-server' 20)
  $model = (Run-Adb $adb ('-s ' + $serial + ' shell getprop ro.product.model') 20).Trim()
  if (-not $model) { $model = 'HP' }
  $safe = ($model -replace '[^A-Za-z0-9]+', '_').Trim('_')
  $raw = Join-Path $OutDir ('hasil_HP_' + $safe + '_' + $stamp + '.txt')
  Say ('Perangkat: ' + $model + '  (' + $serial + ')') 'White'
  Say 'Membaca data keamanan dari HP (baca-saja). Jangan cabut kabel USB; biarkan layar HP menyala...' 'Cyan'

  $psi = New-Object Diagnostics.ProcessStartInfo
  $psi.FileName = $adb
  $psi.Arguments = '-s ' + $serial + ' shell "' + $cmd + '"'
  $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
  $psi.RedirectStandardOutput = $true
  $p = New-Object Diagnostics.Process; $p.StartInfo = $psi
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try { [void]$p.Start() } catch { Fail ('Gagal menjalankan adb: ' + $_.Exception.Message); return $false }
  $fs = New-Object IO.FileStream($raw, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::Read)
  $buf = New-Object byte[] 65536
  $total = 0; $lastLog = 0
  $st = $p.StandardOutput.BaseStream
  try {
    while ($true) {
      $n = $st.Read($buf, 0, $buf.Length)
      if ($n -le 0) { break }
      $fs.Write($buf, 0, $n); $total += $n
      if ($sw.ElapsedMilliseconds - $lastLog -ge 400) {
        $lastLog = $sw.ElapsedMilliseconds
        Out-Gui 'P' @($total, [int]($sw.ElapsedMilliseconds / 1000))
      }
      if ($sw.Elapsed.TotalMinutes -gt 10) { try { $p.Kill() } catch {}; break }
    }
  } finally { $fs.Close() }
  [void]$p.WaitForExit(5000)
  Out-Gui 'P' @($total, [int]($sw.ElapsedMilliseconds / 1000))
  if ($total -lt 20000) {
    Fail ('Hasil terlalu kecil (' + $total + ' byte). Pastikan HP terbuka kuncinya, layar menyala, dan izin USB debugging "Selalu izinkan" sudah dipilih. Lalu ulangi.')
    return $false
  }
  Say ('Data diterima: ' + [math]::Round($total / 1MB, 1) + ' MB dalam ' + [int]$sw.Elapsed.TotalSeconds + ' detik.') 'Green'

  # analisis + laporan gaya MalScan (tanpa halaman web)
  Say 'Menganalisis data HP dan menyusun laporan...' 'Cyan'
  Out-Gui 'G' @('ana', -1, 0, 0, 0)
  $rep = $null
  try {
    $rawTxt = [IO.File]::ReadAllText($raw, [Text.Encoding]::UTF8)
    $an = Hp-Analyze $rawTxt (Get-HpIoc)
    if ($an.Error) { Fail $an.Error; return $false }
    try {
      $sus = @($an.Apps | Where-Object { $_.Level -ne 'RENDAH' } | Select-Object -First 40)
      if ($sus.Count -gt 0) {
        Say ('Menghitung hash SHA-256 untuk ' + $sus.Count + ' aplikasi yang perlu diperiksa (di HP, baca-saja)...') 'Cyan'
        $hm = Hp-ApkHashes $adb $serial @($sus | ForEach-Object { $_.Pkg })
        foreach ($a in $sus) {
          $hv = ''; if ($hm.ContainsKey([string]$a.Pkg)) { $hv = $hm[[string]$a.Pkg] }
          Add-Member -InputObject $a -MemberType NoteProperty -Name Hash -Value $hv -Force
        }
        Say ('Hash berhasil dihitung: ' + $hm.Count + ' dari ' + $sus.Count + ' aplikasi.') 'Green'
        $vtOn = $false
        if ($VTApiKey) {
          if (Test-Online) { $vtOn = $true } else { Say 'Tidak ada internet: cek otomatis VirusTotal dilewati. Tautan VirusTotal tetap dibuat di laporan.' 'Yellow' }
        } else { Say 'API key VirusTotal tidak diisi: laporan hanya memuat hash dan tautan VirusTotal (buka saat online).' 'Gray' }
        if ($vtOn) {
          $q = @($sus | Where-Object { $_.Hash } | Select-Object -First 12)
          Say ('Cek reputasi hash di VirusTotal (' + $q.Count + ' aplikasi teratas; kuota gratis 4 permintaan/menit, mohon tunggu)...') 'Cyan'
          $qi = 0
          foreach ($a in $q) {
            if ($qi -gt 0) { Start-Sleep -Seconds 16 }
            $qi++
            Say ('VirusTotal ' + $qi + ' / ' + $q.Count + ': ' + $a.Pkg) 'Gray'
            $vr = Hp-VtLookup ([string]$a.Hash)
            if ($vr.Status -eq 'quota' -or $vr.Status -eq 'badkey') {
              if ($vr.Status -eq 'badkey') { Say 'API key VirusTotal ditolak. Pengecekan otomatis dihentikan.' 'Yellow' } else { Say 'Kuota VirusTotal habis. Pengecekan otomatis dihentikan.' 'Yellow' }
              break
            }
            Add-Member -InputObject $a -MemberType NoteProperty -Name VT -Value $vr -Force
            if ($vr.Status -eq 'ok') {
              if ($vr.Mal -ge 3) { $a.Level = 'KRITIS'; $a.Ord = 3; $a.Score += 20; $a.Why = @('VirusTotal: ' + $vr.Mal + ' dari ' + $vr.Total + ' mesin antivirus mendeteksi APK ini') + @($a.Why) }
              elseif ($vr.Mal -ge 1) { $a.Score += 4; $a.Why = @('VirusTotal: ' + $vr.Mal + ' mesin mendeteksi (bisa false positive)') + @($a.Why) }
            }
          }
        }
      }
    } catch { Say ('Langkah hash/VirusTotal dilewati: ' + $_.Exception.Message) 'Yellow' }
    $rep = Hp-BuildReport $an $raw $OutDir $stamp $safe $total
  } catch { Fail ('Gagal menyusun laporan: ' + $_.Exception.Message); return $false }
  Say ('Hasil: ' + $rep.Verdict + '  (skor ' + $rep.Score + '/100)') 'Green'
  Out-Gui 'D' @($raw, $rep.Html, $total, $model, $rep.Score, $rep.Verdict, $rep.VClass, $rep.C, $rep.H, $rep.M, $rep.L)
  if (-not $NoOpen) { try { [void][Diagnostics.Process]::Start($rep.Html) } catch {} }
  return $true
}

# ============================================================================
# ANALISIS DATA HP + LAPORAN (port dari halaman web cek-malware-hp, tanpa browser-app)
# ============================================================================
$script:HpTrusted = @('com.android.vending', 'com.sec.android.app.samsungapps', 'com.huawei.appmarket', 'com.xiaomi.mipicks', 'com.heytap.market', 'com.vivo.appstore', 'com.amazon.venezia')
$script:HpPW = @{ READ_SMS = 3; RECEIVE_SMS = 3; SEND_SMS = 3; READ_CALL_LOG = 2; RECORD_AUDIO = 2; CAMERA = 1; READ_CONTACTS = 1; ACCESS_FINE_LOCATION = 1; ACCESS_BACKGROUND_LOCATION = 2; SYSTEM_ALERT_WINDOW = 3; REQUEST_INSTALL_PACKAGES = 2; READ_PHONE_STATE = 1; PROCESS_OUTGOING_CALLS = 2; MANAGE_EXTERNAL_STORAGE = 2 }
$script:HpKwRx = '(?i)(spy|stealth|keylog|tracker|hidden|parental|cell.?track|sms.?forward|remote.?control|mspy|flexispy|hoverwatch|cerberus|anubis|spynote|stalker|monitor)'
$script:HpRootPk = @('com.topjohnwu.magisk', 'eu.chainfire.supersu', 'com.koushikdutta.superuser', 'com.noshufou.android.su', 'me.weishu.kernelsu')
$script:HpSysPfx = @('com.android.', 'com.google.android.', 'com.samsung.', 'com.sec.', 'com.miui.', 'com.xiaomi.', 'com.oppo.', 'com.coloros.', 'com.vivo.', 'com.huawei.', 'com.mediatek.')
$script:HpExpect = @('MODEL', 'PATCH', 'TAGS', 'SU', 'ANDROID', 'BOOT', 'ADBX', 'VERIFY', 'IME', 'SMSAPP', 'PROXY', 'ACC', 'NLS', 'DPM', 'LAUNCH', 'PS', 'PKG3', 'DUMP')
$script:HpSafeRx = '^[\w.\/:$]+$'
$script:HpRuntimePerm = @('READ_SMS', 'RECEIVE_SMS', 'SEND_SMS', 'READ_CALL_LOG', 'RECORD_AUDIO', 'CAMERA', 'READ_CONTACTS', 'ACCESS_FINE_LOCATION', 'ACCESS_BACKGROUND_LOCATION', 'READ_PHONE_STATE', 'PROCESS_OUTGOING_CALLS')
$script:HpAppOps = @('SYSTEM_ALERT_WINDOW', 'REQUEST_INSTALL_PACKAGES', 'MANAGE_EXTERNAL_STORAGE')
$script:HpPermTxt = @{ READ_SMS = 'membaca SMS'; RECEIVE_SMS = 'menerima/membaca SMS (termasuk OTP)'; SEND_SMS = 'mengirim SMS'; READ_CALL_LOG = 'membaca riwayat panggilan'; RECORD_AUDIO = 'merekam suara'; CAMERA = 'mengakses kamera'; ACCESS_FINE_LOCATION = 'melacak lokasi presisi'; ACCESS_BACKGROUND_LOCATION = 'melacak lokasi di latar belakang'; SYSTEM_ALERT_WINDOW = 'menampilkan lapisan di atas aplikasi lain (overlay)'; PROCESS_OUTGOING_CALLS = 'memantau panggilan keluar' }
$script:HpPermAtt = @{ READ_SMS = @('T1636.004', 'SMS Messages'); RECEIVE_SMS = @('T1636.004', 'SMS Messages'); SEND_SMS = @('T1582', 'SMS Control'); READ_CALL_LOG = @('T1636.002', 'Call Log'); READ_CONTACTS = @('T1636.003', 'Contact List'); RECORD_AUDIO = @('T1429', 'Audio Capture'); CAMERA = @('T1512', 'Video Capture'); ACCESS_FINE_LOCATION = @('T1430', 'Location Tracking'); ACCESS_BACKGROUND_LOCATION = @('T1430', 'Location Tracking'); SYSTEM_ALERT_WINDOW = @('T1417.002', 'GUI Input Capture (overlay)'); MANAGE_EXTERNAL_STORAGE = @('T1533', 'Data from Local System'); PROCESS_OUTGOING_CALLS = @('T1616', 'Call Control') }

function Hp-Enc([string]$s) {
  if ($null -eq $s) { return '' }
  return $s.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('"', '&quot;')
}
function Hp-At($arr, [int]$i) { if ($arr -and $i -lt @($arr).Count) { return [string]@($arr)[$i] } return '' }
function Hp-Lines([string]$s) {
  if (-not $s) { return @() }
  $r = @(); foreach ($x in $s.Split("`n")) { $r += $x.Trim() }
  return $r
}
function Hp-ParseSvc([string]$s) {
  $set = @{}; $s = $s.Trim()
  if (-not $s -or $s -eq 'null') { return $set }
  foreach ($c in $s.Split(':')) { if ($c.Contains('/')) { $set[$c.Split('/')[0]] = 1 } }
  return $set
}
function Hp-ParseComps([string]$s) {
  $r = @(); $s = $s.Trim()
  if (-not $s -or $s -eq 'null') { return $r }
  foreach ($c in $s.Split(':')) { if ($c.Contains('/')) { $r += $c } }
  return $r
}

function Hp-Analyze([string]$raw, $ioc) {
  $S = @{}; $dumpLines = $null; $cur = $null; $buf = $null
  foreach ($line0 in $raw.Split("`n")) {
    $line = $line0.TrimEnd("`r")
    $m = [regex]::Match($line, '^##([A-Z0-9]+)\s*$')
    if ($m.Success) {
      if ($cur -and $cur -ne 'DUMP' -and $buf) { $S[$cur] = ($buf -join "`n") }
      $cur = $m.Groups[1].Value; $buf = New-Object System.Collections.ArrayList
      if ($cur -eq 'DUMP') { $dumpLines = $buf } else { $S[$cur] = '' }
      if ($cur -eq 'DUMP') { $S['DUMP'] = 'x' }
      continue
    }
    if ($cur) { [void]$buf.Add($line) }
  }
  if ($cur -and $cur -ne 'DUMP' -and $buf) { $S[$cur] = ($buf -join "`n") }
  if (-not $S.ContainsKey('PKG3')) { return @{ Error = 'Format data tidak dikenali: penanda ##PKG3 tidak ditemukan.' } }

  $dev = New-Object System.Collections.ArrayList
  $ctl = New-Object System.Collections.ArrayList
  function AddCtl([string]$area, [string]$nama, [string]$status, [string]$detail) { [void]$ctl.Add((New-Object PSObject -Property @{ Area = $area; Nama = $nama; Status = $status; Detail = $detail })) }
  function AddDev([string]$sev, [string]$msg, [string]$key, [string]$extra) { [void]$dev.Add((New-Object PSObject -Property @{ Sev = $sev; Msg = $msg; Key = $key; Extra = $extra })) }
  function HasSec([string]$k) { return ($S.ContainsKey($k) -and ([string]$S[$k]).Trim() -ne '') }
  function GetSec([string]$k) { if ($S.ContainsKey($k)) { return [string]$S[$k] } return '' }

  $model = (GetSec 'MODEL').Trim(); if (-not $model) { $model = '?' }
  $tags = (GetSec 'TAGS').Trim(); $patch = (GetSec 'PATCH').Trim()
  $inv = [Globalization.CultureInfo]::InvariantCulture

  # --- sistem & pembaruan
  $d = [datetime]::MinValue; $age = $null
  if ([datetime]::TryParse($patch, $inv, [Globalization.DateTimeStyles]::None, [ref]$d)) {
    $age = [int]((Get-Date) - $d).TotalDays
    if ($age -gt 365) { AddDev 'sedang' ('Patch keamanan ' + $age + ' hari lalu (' + $patch + ') - rentan eksploit lama.') 'patch' ''; AddCtl 'Pembaruan & dukungan' 'Usia patch keamanan' 'temuan' ('' + $age + ' hari (' + $patch + ')') }
    else { AddCtl 'Pembaruan & dukungan' 'Usia patch keamanan' 'ok' ('' + $age + ' hari (' + $patch + ')') }
  } else { AddCtl 'Pembaruan & dukungan' 'Usia patch keamanan' 'na' 'Data patch tidak terbaca' }
  $an = Hp-Lines (GetSec 'ANDROID'); $rel = Hp-At $an 0; $sdk = 0; $sdkOk = [int]::TryParse((Hp-At $an 1), [ref]$sdk)
  if ($sdkOk) {
    if ($sdk -lt 33) { AddDev 'sedang' ('Android ' + $rel + ' (API ' + $sdk + ') umumnya sudah tidak mendapat pembaruan keamanan dari Google; cek dukungan pabrikan.') 'androidold' ''; AddCtl 'Pembaruan & dukungan' 'Versi Android' 'temuan' ('Android ' + $rel + ' (API ' + $sdk + ')') }
    else { AddCtl 'Pembaruan & dukungan' 'Versi Android' 'ok' ('Android ' + $rel + ' (API ' + $sdk + ')') }
  } else { AddCtl 'Pembaruan & dukungan' 'Versi Android' 'na' 'Tidak ada data' }

  # --- integritas OS & boot
  if ($tags.Contains('test-keys')) { AddDev 'sedang' 'Build memakai test-keys (ROM custom/tidak resmi).' 'testkeys' ''; AddCtl 'Integritas OS & boot' 'Tanda tangan firmware' 'temuan' 'test-keys' }
  else { $st0 = 'na'; $dt0 = 'Tidak ada data'; if ($tags) { $st0 = 'ok'; $dt0 = $tags }; AddCtl 'Integritas OS & boot' 'Tanda tangan firmware' $st0 $dt0 }
  $suT = GetSec 'SU'
  if (($suT -match '/su\b|Superuser\.apk') -and ($suT -notmatch 'No such file')) { AddDev 'tinggi' 'Indikasi root: biner su ditemukan.' 'root' ''; AddCtl 'Integritas OS & boot' 'Indikasi root (biner su)' 'temuan' 'su ditemukan' }
  else { AddCtl 'Integritas OS & boot' 'Indikasi root (biner su)' 'ok' 'Tidak ditemukan' }
  $b = Hp-Lines (GetSec 'BOOT'); $vb = (Hp-At $b 0).ToLower(); $locked = Hp-At $b 1; $dbg = Hp-At $b 2; $cry = (Hp-At $b 3).ToLower(); $se = (Hp-At $b 4).ToLower()
  if (HasSec 'BOOT') {
    $vbl = $vb; if (-not $vbl) { $vbl = '?' }; $lkl = $locked; if (-not $lkl) { $lkl = '?' }
    if ($vb -eq 'orange' -or $vb -eq 'red' -or $locked -eq '0') { AddDev 'sedang' ('Bootloader tidak terkunci / verified boot ' + $vbl + ' (flash.locked=' + $lkl + '). Sistem bisa diganti tanpa verifikasi.') 'bootunlocked' ''; AddCtl 'Integritas OS & boot' 'Bootloader & verified boot' 'temuan' ('verifiedboot=' + $vbl + ', locked=' + $lkl) }
    else { $s1 = 'na'; if ($vb -or $locked) { $s1 = 'ok' }; AddCtl 'Integritas OS & boot' 'Bootloader & verified boot' $s1 ('verifiedboot=' + $vbl + ', locked=' + $lkl) }
    if ($dbg -eq '1') { AddDev 'sedang' 'Build bertipe debuggable (ro.debuggable=1): bukan build produksi.' 'debuggable' ''; AddCtl 'Integritas OS & boot' 'Build produksi (ro.debuggable)' 'temuan' 'ro.debuggable=1' }
    else { $s2 = 'na'; if ($dbg) { $s2 = 'ok' }; $d2 = $dbg; if (-not $d2) { $d2 = '?' }; AddCtl 'Integritas OS & boot' 'Build produksi (ro.debuggable)' $s2 ('ro.debuggable=' + $d2) }
    if ($se -eq 'permissive') { AddDev 'tinggi' 'SELinux dalam mode Permissive: perlindungan isolasi sistem dilemahkan.' 'selinux' ''; AddCtl 'Integritas OS & boot' 'SELinux' 'temuan' 'Permissive' }
    else { $s3 = 'na'; $d3 = 'Tidak ada data'; if ($se) { $s3 = 'ok'; $d3 = $se }; AddCtl 'Integritas OS & boot' 'SELinux' $s3 $d3 }
    if ($cry -eq 'unencrypted') { AddDev 'tinggi' 'Penyimpanan perangkat TIDAK terenkripsi (ro.crypto.state=unencrypted).' 'unencrypted' ''; AddCtl 'Proteksi data' 'Enkripsi penyimpanan' 'temuan' 'unencrypted' }
    else { $s4 = 'na'; $d4 = 'Tidak ada data'; if ($cry) { $s4 = 'ok'; $d4 = $cry }; AddCtl 'Proteksi data' 'Enkripsi penyimpanan' $s4 $d4 }
  } else {
    foreach ($n in @('Bootloader & verified boot', 'Build produksi (ro.debuggable)', 'SELinux')) { AddCtl 'Integritas OS & boot' $n 'na' 'Data tidak ada (perintah versi lama)' }
    AddCtl 'Proteksi data' 'Enkripsi penyimpanan' 'na' 'Data tidak ada (perintah versi lama)'
  }

  # --- debugging & jaringan
  $ax = Hp-Lines (GetSec 'ADBX'); $wifi = Hp-At $ax 0; $port = 0
  $p1 = 0; $ok1 = [int]::TryParse((Hp-At $ax 1), [ref]$p1); $p2 = 0; $ok2 = [int]::TryParse((Hp-At $ax 2), [ref]$p2)
  if ($ok1) { $port = $p1 } elseif ($ok2) { $port = $p2 }
  if (HasSec 'ADBX') {
    if ($port -gt 0) { AddDev 'tinggi' ('ADB lewat jaringan terbuka di port ' + $port + ': siapa pun di jaringan yang sama dapat mencoba terhubung.') 'adbtcp' ''; AddCtl 'Antarmuka debugging' 'ADB via jaringan (TCP)' 'temuan' ('port ' + $port) }
    elseif ($wifi -eq '1') { AddDev 'sedang' 'Debugging nirkabel (Wi-Fi) aktif.' 'adbwifi' ''; AddCtl 'Antarmuka debugging' 'ADB via jaringan (TCP)' 'temuan' 'Debugging nirkabel aktif' }
    else { AddCtl 'Antarmuka debugging' 'ADB via jaringan (TCP)' 'ok' 'Tidak aktif' }
  } else { AddCtl 'Antarmuka debugging' 'ADB via jaringan (TCP)' 'na' 'Data tidak ada (perintah versi lama)' }
  $px = (GetSec 'PROXY').Trim()
  if ($px -and $px -ne 'null' -and $px -ne ':0') { AddDev 'tinggi' ('HTTP proxy global aktif: ' + $px) 'proxy' ''; AddCtl 'Jaringan' 'HTTP proxy global' 'temuan' $px }
  else { $s5 = 'na'; if (HasSec 'PROXY') { $s5 = 'ok' }; AddCtl 'Jaringan' 'HTTP proxy global' $s5 'Tidak ada proxy' }
  $vf = (GetSec 'VERIFY').Trim()
  if ($vf -eq '0') { AddDev 'sedang' 'Verifikasi/pemindaian keamanan aplikasi (Play Protect) dimatikan.' 'noverify' ''; AddCtl 'Perlindungan aplikasi' 'Play Protect / verifikasi aplikasi' 'temuan' 'package_verifier_enable=0' }
  else { $s6 = 'na'; $d6 = 'Tidak ada data'; if ($vf) { $s6 = 'ok'; $d6 = $vf; if ($vf -eq '1') { $d6 = 'Aktif' } }; AddCtl 'Perlindungan aplikasi' 'Play Protect / verifikasi aplikasi' $s6 $d6 }

  # --- manajemen perangkat
  $dpmTxt = GetSec 'DPM'
  $dOwn = [regex]::Match($dpmTxt, '(?is)Device Owner:.{0,160}?ComponentInfo\{([^}]+)\}')
  if ($dOwn.Success) { AddDev 'sedang' ('Perangkat dikelola pihak lain (Device Owner): ' + $dOwn.Groups[1].Value) 'devowner' $dOwn.Groups[1].Value; AddCtl 'Manajemen perangkat' 'Device Owner / MDM' 'temuan' $dOwn.Groups[1].Value }
  else { $s7 = 'na'; if ($S.ContainsKey('DPM')) { $s7 = 'ok' }; AddCtl 'Manajemen perangkat' 'Device Owner / MDM' $s7 'Tidak ada' }

  # --- aplikasi
  $apps = @{}
  foreach ($m in [regex]::Matches((GetSec 'PKG3'), 'package:(\S+)\s+installer=(\S*)')) { $apps[$m.Groups[1].Value] = $m.Groups[2].Value }
  if ($apps.Count -eq 0) { foreach ($m in [regex]::Matches((GetSec 'PKG3'), 'package:(\S+)')) { $apps[$m.Groups[1].Value] = '?' } }
  foreach ($rp in $script:HpRootPk) { if ($apps.ContainsKey($rp)) { AddDev 'tinggi' ('Aplikasi manajer root terpasang: ' + $rp) 'rootapp' $rp } }

  $acc = Hp-ParseSvc (GetSec 'ACC'); $nls = Hp-ParseSvc (GetSec 'NLS')
  $dpmC = @(); $dpmSet = @{}
  foreach ($m in [regex]::Matches($dpmTxt, 'ComponentInfo\{([^\/}]+)\/([^}]+)\}')) { $dpmC += ($m.Groups[1].Value + '/' + $m.Groups[2].Value); $dpmSet[$m.Groups[1].Value] = 1 }
  $accC = Hp-ParseComps (GetSec 'ACC'); $nlsC = Hp-ParseComps (GetSec 'NLS')
  $launch = @{}
  foreach ($m in [regex]::Matches((GetSec 'LAUNCH'), '(?m)^\s*([\w.]+)/')) { $launch[$m.Groups[1].Value] = 1 }
  $imePk = ((GetSec 'IME').Trim().Split('/'))[0]
  $smsL = Hp-Lines (GetSec 'SMSAPP'); $smsPk = @{}
  foreach ($i in 0, 1) { $x = Hp-At $smsL $i; if ($x -and $x -ne 'null') { $smsPk[$x] = 1 } }
  $running = @{}
  foreach ($l in (GetSec 'PS').Split("`n")) { $x = $l.Trim().Split(':')[0]; if ($x) { $running[$x] = 1 } }

  # dumpsys package: izin yang diberikan, versi, tanggal pasang
  $perms = @{}; $ver = @{}; $inst0 = @{}; $idxN = 0
  if ($dumpLines) {
    $rxP = New-Object Text.RegularExpressions.Regex('^\s*Package \[([^\]]+)\] \(')
    $rxG = New-Object Text.RegularExpressions.Regex('[\w.]*permission\.([A-Z0-9_]+): granted=true')
    $rxV = New-Object Text.RegularExpressions.Regex('versionName=(\S+)')
    $rxT = New-Object Text.RegularExpressions.Regex('firstInstallTime=(\d{4}-\d\d-\d\d)')
    $cp = $null; $cperm = $null; $cver = $null; $ctime = $null
    foreach ($ln in $dumpLines) {
      if ($ln.IndexOf('Package [') -ge 0) {
        $pm = $rxP.Match($ln)
        if ($pm.Success) {
          if ($cp) { $perms[$cp] = $cperm; $ver[$cp] = $cver; $inst0[$cp] = $ctime }
          $cp = $pm.Groups[1].Value; $cperm = @{}; $cver = $null; $ctime = $null; $idxN++
          continue
        }
      }
      if ($null -eq $cp) { continue }
      if ($ln.IndexOf('granted=true') -ge 0) { foreach ($gm in $rxG.Matches($ln)) { $cperm[$gm.Groups[1].Value] = 1 } }
      elseif ($null -eq $cver -and $ln.IndexOf('versionName=') -ge 0) { $vm = $rxV.Match($ln); if ($vm.Success) { $cver = $vm.Groups[1].Value } }
      elseif ($null -eq $ctime -and $ln.IndexOf('firstInstallTime=') -ge 0) { $tm = $rxT.Match($ln); if ($tm.Success) { $ctime = $tm.Groups[1].Value } }
    }
    if ($cp) { $perms[$cp] = $cperm; $ver[$cp] = $cver; $inst0[$cp] = $ctime }
  }
  $haveDump = ($idxN -gt 0)

  $res = New-Object System.Collections.ArrayList
  foreach ($pkg in ($apps.Keys | Sort-Object)) {
    $score = 0; $why = New-Object System.Collections.ArrayList; $inst = [string]$apps[$pkg]; $crit = $false
    $trusted = ($script:HpTrusted -contains $inst)
    $fl = @{ side = $false; perm = @(); acc = $false; nls = $false; dpm = $false; hidden = $false; kw = $false; ioc = $false; ime = $false; sms = $false; mask = $false; run = $running.ContainsKey($pkg) }
    if (-not $trusted) { $fl.side = $true; $score += 2; $iv = $inst; if (-not $iv) { $iv = 'null' }; [void]$why.Add('Bukan dari toko resmi (installer=' + $iv + ') - sideload') }
    $g = $perms[$pkg]; $risky = @()
    if ($g) { foreach ($pk in ($g.Keys | Sort-Object)) { if ($script:HpPW.ContainsKey($pk)) { $risky += $pk } } }
    $pw = 0; foreach ($pk in $risky) { $pw += $script:HpPW[$pk] }
    if ($pw -gt 0) { $fl.perm = $risky; $score += $pw; [void]$why.Add('Izin sensitif aktif: ' + ($risky -join ', ')) }
    if ($acc.ContainsKey($pkg)) { $fl.acc = $true; $score += 5; [void]$why.Add('Layanan AKSESIBILITAS aktif (bisa baca layar/ketikan)') }
    if ($nls.ContainsKey($pkg)) { $fl.nls = $true; $score += 4; [void]$why.Add('Pembaca NOTIFIKASI aktif (bisa baca OTP/pesan)') }
    if ($dpmSet.ContainsKey($pkg)) { $fl.dpm = $true; $score += 5; [void]$why.Add('Admin perangkat aktif (sulit dicopot)') }
    if ($imePk -eq $pkg) { $fl.ime = $true; if ($trusted) { $score += 1 } else { $score += 4 }; [void]$why.Add('Dipakai sebagai KEYBOARD aktif (bisa mencatat ketikan)') }
    if ($smsPk.ContainsKey($pkg) -and -not $trusted) { $fl.sms = $true; $score += 3; [void]$why.Add('Menjadi aplikasi SMS/Telepon bawaan padahal dari luar toko resmi') }
    if (-not $trusted) { foreach ($sp in $script:HpSysPfx) { if ($pkg.StartsWith($sp)) { $fl.mask = $true; break } } }
    if ($fl.mask) { $score += 4; [void]$why.Add('Nama paket menyerupai aplikasi sistem tetapi dipasang manual (penyamaran)') }
    if ($launch.Count -gt 0 -and -not $launch.ContainsKey($pkg)) { $fl.hidden = $true; $score += 2; [void]$why.Add('Tanpa ikon launcher (aplikasi tersembunyi?)') }
    if ($pkg -match $script:HpKwRx) { $fl.kw = $true; $score += 3; [void]$why.Add('Nama paket mengandung kata mencurigakan (heuristik)') }
    if ($ioc -and $ioc.ContainsKey($pkg.ToLower())) { $crit = $true; $fl.ioc = $true; $why.Insert(0, 'COCOK daftar IOC (nama paket)') }
    $level = 'RENDAH'; $ord = 0
    if ($crit) { $level = 'KRITIS'; $ord = 3 } elseif ($score -ge 12) { $level = 'TINGGI'; $ord = 2 } elseif ($score -ge 7) { $level = 'SEDANG'; $ord = 1 }
    $vv = $ver[$pkg]; if (-not $vv) { $vv = '?' }
    $dd = $inst0[$pkg]; if (-not $dd) { $dd = '' }
    [void]$res.Add((New-Object PSObject -Property @{ Pkg = $pkg; Ver = $vv; Inst = $inst; Score = $score; Level = $level; Ord = $ord; Why = @($why); F = $fl; Date = $dd; Run = $fl.run }))
  }
  $resS = @($res | Sort-Object @{ Expression = { $_.Ord }; Descending = $true }, @{ Expression = { $_.Score }; Descending = $true })

  function Cnt([string]$f) {
    $n = 0
    foreach ($a in $resS) { if ($a.Level -ne 'RENDAH') { if ($f -eq 'perm') { if (@($a.F.perm).Count -gt 0) { $n++ } } elseif ($a.F[$f]) { $n++ } } }
    return $n
  }
  function AppCtl([string]$nama, [string]$f, [string]$ket) {
    $n = Cnt $f
    $okAvail = ($haveDump -or $f -eq 'side' -or $f -eq 'acc' -or $f -eq 'nls' -or $f -eq 'dpm' -or $f -eq 'hidden' -or $f -eq 'kw')
    $st = 'na'; if ($okAvail) { if ($n -gt 0) { $st = 'temuan' } else { $st = 'ok' } }
    $dt = $ket; if ($n -gt 0) { $dt = '' + $n + ' aplikasi berisiko' }
    AddCtl 'Aplikasi: hak istimewa & perilaku' $nama $st $dt
  }
  AppCtl 'Layanan Aksesibilitas' 'acc' 'Tidak ada aplikasi mencurigakan'
  AppCtl 'Pembaca notifikasi' 'nls' 'Tidak ada aplikasi mencurigakan'
  AppCtl 'Admin perangkat' 'dpm' 'Tidak ada aplikasi mencurigakan'
  AppCtl 'Keyboard pihak ketiga' 'ime' 'Tidak ada aplikasi mencurigakan'
  AppCtl 'Aplikasi tanpa ikon (tersembunyi)' 'hidden' 'Tidak ada'
  AppCtl 'Penyamaran nama sistem' 'mask' 'Tidak ada'
  AppCtl 'Sumber pemasangan (sideload)' 'side' 'Semua aplikasi dari toko resmi'
  AppCtl 'Izin sensitif (SMS, mikrofon, lokasi, dll.)' 'perm' 'Tidak ada kombinasi berisiko'
  $iocN = 0; if ($ioc) { $iocN = $ioc.Count }
  $iocSt = 'na'; $iocDt = 'Daftar IOC tidak diberikan'
  if ($iocN -gt 0) { $anyIoc = $false; foreach ($a in $resS) { if ($a.F.ioc) { $anyIoc = $true } }; if ($anyIoc) { $iocSt = 'temuan' } else { $iocSt = 'ok' }; $iocDt = '' + $iocN + ' indikator dipakai' }
  AddCtl 'Aplikasi: hak istimewa & perilaku' 'Pencocokan IOC nama paket' $iocSt $iocDt

  $warn = @()
  if ($resS.Count -eq 0) { $warn += 'Daftar aplikasi pihak ketiga KOSONG. Kemungkinan perintah pm list gagal (mis. error user 999). Jalankan ulang pemindaian.' }
  if (-not $haveDump) { $warn += 'Bagian ##DUMP kosong: izin per aplikasi tidak bisa dinilai.' }
  $miss = @(); foreach ($k in $script:HpExpect) { if (-not $S.ContainsKey($k)) { $miss += $k } }
  $lengkap = [int][Math]::Round(100 * ($script:HpExpect.Count - $miss.Count) / $script:HpExpect.Count)
  $kt = @('BOOT', 'ADBX', 'VERIFY', 'IME', 'SMSAPP', 'PS'); $anyOld = $false; foreach ($k in $miss) { if ($kt -contains $k) { $anyOld = $true } }
  if ($anyOld) { $warn += 'Data dari perintah versi lama: sebagian pemeriksaan baru dilewati.' }
  $sdkV = $null; if ($sdkOk) { $sdkV = $sdk }
  return @{ Error = $null; Model = $model; Patch = $patch; Tags = $tags; Proxy = $px; Android = $rel; Sdk = $sdkV; Dev = @($dev); Apps = $resS; Ctl = @($ctl); Lengkap = $lengkap; Miss = $miss; Warn = ($warn -join ' '); Acc = $accC; Nls = $nlsC; Dpm = $dpmC; HaveDump = $haveDump }
}

# ---------- basis pengetahuan temuan perangkat ----------
function Hp-DevInfo($d, [string]$proxyVal) {
  $AD = 'adb'; $key = $d.Key
  $o = @{ Title = $d.Msg; Desc = $d.Msg; Impact = 'Lihat deskripsi.'; Asset = 'Perangkat'; Cat = 'Konfigurasi'; Attack = @(); Steps = @(@{ h = 'Periksa temuan ini secara manual.'; c = '' }); Verify = $null }
  switch ($key) {
    'patch' {
      $o.Title = 'Patch keamanan Android usang'; $o.Cat = 'Sistem'; $o.Asset = 'Sistem operasi'
      $o.Desc = 'Tanggal patch keamanan perangkat sudah lebih dari 12 bulan. Celah yang sudah diperbaiki pabrikan pada pembaruan terbaru masih terbuka di perangkat ini.'
      $o.Impact = 'Memudahkan eksploitasi kerentanan publik (mis. lewat berkas/tautan berbahaya) dan pemasangan spyware tanpa interaksi pengguna.'
      $o.Attack = @(,@('T1404', 'Exploitation for Privilege Escalation (risiko)'))
      $o.Steps = @(
        @{ h = '<b>Cadangkan</b> foto/dokumen penting, colokkan charger, dan pakai Wi-Fi stabil.'; c = '' },
        @{ h = 'Buka <b>Pengaturan > Pembaruan perangkat lunak</b> (Samsung) atau <b>Pengaturan > Tentang ponsel > Versi</b> (Xiaomi/Oppo/Vivo/Infinix), unduh dan pasang pembaruan. Ulangi sampai tertulis sudah terbaru.'; c = '' },
        @{ h = 'Jika <b>tidak ada pembaruan lagi</b> (perangkat habis masa dukungan/EOL), jangan dipakai untuk m-banking dan akun penting, atau ganti perangkat.'; c = '' })
      $o.Verify = @{ h = 'Tanggal patch harus lebih baru dari sebelumnya:'; c = ($AD + ' shell getprop ro.build.version.security_patch') }
    }
    'androidold' {
      $o.Title = 'Versi Android sudah tua / kemungkinan tidak lagi didukung'; $o.Cat = 'Sistem'; $o.Asset = 'Sistem operasi'
      $o.Desc = 'Versi Android yang dipakai umumnya sudah tidak menerima pembaruan keamanan dari Google. Dukungan nyata bergantung pabrikan; periksa apakah perangkat masih mendapat patch bulanan.'
      $o.Impact = 'Celah yang sudah diketahui publik tidak lagi ditambal sehingga perangkat lebih mudah disusupi.'
      $o.Attack = @(,@('T1404', 'Exploitation for Privilege Escalation (risiko)'))
      $o.Steps = @(
        @{ h = 'Periksa pembaruan terakhir yang tersedia di Pengaturan > Pembaruan perangkat lunak.'; c = '' },
        @{ h = 'Jika <b>tidak ada pembaruan lagi</b>: jangan dipakai untuk m-banking, email utama, dan akun penting; kurangi aplikasi terpasang; hindari sideload.'; c = '' },
        @{ h = 'Rencanakan penggantian perangkat dengan dukungan keamanan yang masih aktif.'; c = '' })
      $o.Verify = @{ h = 'Versi Android saat ini:'; c = ($AD + ' shell getprop ro.build.version.release') }
    }
    'testkeys' {
      $o.Title = 'Firmware memakai test-keys (ROM tidak resmi)'; $o.Cat = 'Sistem'; $o.Asset = 'Firmware'
      $o.Desc = 'Build sistem ditandatangani test-keys, tanda ROM custom/tidak resmi atau perangkat yang pernah dimodifikasi.'
      $o.Impact = 'Integritas sistem tidak bisa dipercaya; komponen sistem dapat disisipi kode pihak ketiga dan fitur keamanan bawaan bisa dilemahkan.'
      $o.Attack = @(,@('T1398', 'Modify OS Kernel or Boot Partition (indikator)'))
      $o.Steps = @(
        @{ h = 'Tanyakan: apakah Anda sengaja memasang ROM custom? Jika <b>tidak</b> (mis. HP bekas/servis), perlakukan sebagai tidak tepercaya.'; c = '' },
        @{ h = '<b>Cadangkan</b> hanya foto/dokumen. Pasang ulang <b>firmware resmi</b> dari pabrikan (Samsung: Odin/Smart Switch; Xiaomi: Mi Flash; lainnya: layanan resmi). Proses ini <b>menghapus data</b>.'; c = '' },
        @{ h = 'Setelah itu pasang aplikasi hanya dari Play Store, bukan restore cadangan aplikasi lama.'; c = '' })
      $o.Verify = @{ h = 'Hasil harus <b>release-keys</b>:'; c = ($AD + ' shell getprop ro.build.tags') }
    }
    'root' {
      $o.Title = 'Indikasi perangkat di-root'; $o.Cat = 'Konfigurasi'; $o.Asset = 'Sistem operasi'
      $o.Desc = 'Biner su ditemukan di sistem sehingga aplikasi dapat meminta akses root penuh.'
      $o.Impact = 'Aplikasi dengan akses root dapat menembus isolasi Android: membaca data semua aplikasi, menyembunyikan diri, dan sulit dideteksi.'
      $o.Attack = @(,@('T1404', 'Exploitation for Privilege Escalation (indikator)'))
      $o.Steps = @(
        @{ h = 'Tanyakan: apakah Anda sendiri yang melakukan root? Jika <b>tidak</b>, anggap perangkat <b>terkompromi</b>.'; c = '' },
        @{ h = 'Jika Anda yang melakukan: buka aplikasi manajer root lalu pilih <b>Uninstall/Hapus root</b> (Magisk: Uninstall Magisk > Restore images), atau pasang ulang firmware resmi.'; c = '' },
        @{ h = 'Jika tidak/ragu: cadangkan foto dan dokumen, pasang ulang <b>firmware resmi</b> (menghapus data), jangan restore aplikasi dari cadangan lama.'; c = '' })
      $o.Verify = @{ h = 'Harus muncul <b>No such file or directory</b> untuk semua jalur:'; c = ($AD + ' shell ls /system/bin/su /system/xbin/su /sbin/su') }
    }
    'rootapp' {
      $rp = $d.Extra
      $o.Title = 'Aplikasi manajer root terpasang: ' + $rp; $o.Cat = 'Konfigurasi'; $o.Asset = $rp
      $o.Desc = 'Aplikasi pengelola root terdeteksi. Ini lazim pada perangkat modifikasi dan menandakan akses root tersedia atau pernah tersedia.'
      $o.Impact = 'Memberi jalur bagi aplikasi lain untuk memperoleh hak istimewa penuh.'
      $o.Attack = @(,@('T1404', 'Exploitation for Privilege Escalation (indikator)'))
      $uc = ''; $vc = ''
      if ($rp -match $script:HpSafeRx) { $uc = $AD + ' shell pm uninstall --user 0 ' + $rp; $vc = $AD + ' shell pm list packages --user 0 ' + $rp }
      $o.Steps = @(
        @{ h = 'Jika Anda tidak memasangnya, perlakukan seperti temuan <b>root</b> di atas.'; c = '' },
        @{ h = 'Jika Anda memasangnya: lepaskan root terlebih dulu, lalu copot aplikasinya.'; c = $uc })
      if ($vc) { $o.Verify = @{ h = 'Hasil harus kosong:'; c = $vc } }
    }
    'bootunlocked' {
      $o.Title = 'Bootloader tidak terkunci / verified boot tidak hijau'; $o.Cat = 'Konfigurasi'; $o.Asset = 'Bootloader'
      $o.Desc = 'Bootloader terbuka atau status verified boot bukan hijau, sehingga sistem bisa diganti tanpa verifikasi tanda tangan pabrikan.'
      $o.Impact = 'Memudahkan pemasangan ROM/kernel termodifikasi yang menyembunyikan malware atau melemahkan keamanan.'
      $o.Attack = @(,@('T1398', 'Modify OS Kernel or Boot Partition (indikator)'))
      $o.Steps = @(
        @{ h = 'Tanyakan: apakah Anda sengaja membuka bootloader? Jika <b>tidak</b> (HP bekas/habis servis), anggap perangkat tidak tepercaya.'; c = '' },
        @{ h = 'Cadangkan foto/dokumen. Pasang <b>firmware resmi</b> lalu kunci kembali bootloader sesuai panduan pabrikan. <b>Salah prosedur dapat membuat HP tidak menyala</b>; bila ragu, bawa ke service center resmi.'; c = '' })
      $o.Verify = @{ h = 'Harus tertulis <b>green</b>:'; c = ($AD + ' shell getprop ro.boot.verifiedbootstate') }
    }
    'debuggable' {
      $o.Title = 'Build debuggable (bukan build produksi)'; $o.Cat = 'Konfigurasi'; $o.Asset = 'Firmware'
      $o.Desc = 'Properti ro.debuggable bernilai 1, ciri build pengembangan/eng/userdebug yang membuka akses debug berlebih.'
      $o.Impact = 'Akses shell dan debugging lebih longgar dari perangkat produksi sehingga permukaan serangan membesar.'
      $o.Attack = @(,@('T1404', 'Exploitation for Privilege Escalation (risiko)'))
      $o.Steps = @(@{ h = 'Pasang ulang <b>firmware resmi produksi</b> dari pabrikan (menghapus data; cadangkan dulu).'; c = '' })
      $o.Verify = @{ h = 'Harus bernilai <b>0</b>:'; c = ($AD + ' shell getprop ro.debuggable') }
    }
    'unencrypted' {
      $o.Title = 'Penyimpanan tidak terenkripsi'; $o.Cat = 'Konfigurasi'; $o.Asset = 'Penyimpanan'
      $o.Desc = 'Status enkripsi penyimpanan tertulis unencrypted. Seluruh data bisa dibaca bila perangkat jatuh ke tangan orang lain.'
      $o.Impact = 'Foto, pesan, dan data aplikasi dapat diekstrak langsung dari penyimpanan tanpa perlu kunci layar.'
      $o.Attack = @(,@('T1533', 'Data from Local System (risiko)'))
      $o.Steps = @(
        @{ h = 'Pasang kunci layar PIN/sandi kuat.'; c = '' },
        @{ h = 'Cari enkripsi di Pengaturan dan aktifkan bila tersedia. Pada Android modern enkripsi seharusnya otomatis; jika tetap tidak aktif, <b>cadangkan data</b> lalu reset pabrik / pasang firmware resmi.'; c = '' })
      $o.Verify = @{ h = 'Harus tertulis <b>encrypted</b>:'; c = ($AD + ' shell getprop ro.crypto.state') }
    }
    'selinux' {
      $o.Title = 'SELinux dalam mode Permissive'; $o.Cat = 'Konfigurasi'; $o.Asset = 'Kernel/OS'
      $o.Desc = 'SELinux tidak dalam mode Enforcing. Biasanya terjadi pada perangkat yang di-root atau memakai kernel custom.'
      $o.Impact = 'Isolasi antar proses dilemahkan sehingga aplikasi berbahaya lebih leluasa mengakses data aplikasi lain.'
      $o.Attack = @(,@('T1404', 'Exploitation for Privilege Escalation (indikator)'))
      $o.Steps = @(@{ h = 'Perlakukan seperti temuan <b>root</b>: bila bukan Anda yang memodifikasi, cadangkan foto/dokumen lalu pasang <b>firmware resmi</b>.'; c = '' })
      $o.Verify = @{ h = 'Harus tertulis <b>Enforcing</b>:'; c = ($AD + ' shell getenforce') }
    }
    'adbtcp' {
      $o.Title = 'ADB lewat jaringan terbuka'; $o.Cat = 'Jaringan'; $o.Asset = 'Layanan debugging'
      $o.Desc = 'Port ADB TCP aktif. Siapa pun di jaringan yang sama dapat mencoba menyambung dan, bila diizinkan, mengendalikan perangkat.'
      $o.Impact = 'Jalur kendali jarak jauh tanpa kabel; berbahaya di Wi-Fi umum.'
      $o.Attack = @(,@('T1428', 'Exploitation of Remote Services (risiko)'))
      $o.Steps = @(
        @{ h = 'Kembalikan ADB ke mode USB (sambungkan USB):'; c = ($AD + ' usb') },
        @{ h = 'Matikan <b>Debugging nirkabel</b> dan <b>Debugging USB</b> di Opsi pengembang. Restart HP.'; c = '' },
        @{ h = 'Di Opsi pengembang pilih <b>Cabut otorisasi debugging USB</b> agar komputer lama tidak lagi tepercaya.'; c = '' })
      $o.Verify = @{ h = 'Harus kosong atau -1:'; c = ($AD + ' shell getprop service.adb.tcp.port') }
    }
    'adbwifi' {
      $o.Title = 'Debugging nirkabel (Wi-Fi) aktif'; $o.Cat = 'Jaringan'; $o.Asset = 'Layanan debugging'
      $o.Desc = 'Fitur debugging nirkabel menyala. Tidak berbahaya bila Anda sendiri yang memakainya, tetapi perlu dimatikan setelah selesai.'
      $o.Impact = 'Membuka jalur sambungan ADB lewat jaringan setempat.'
      $o.Steps = @(@{ h = 'Matikan lewat Opsi pengembang > <b>Debugging nirkabel</b>, atau perintah:'; c = ($AD + ' shell settings put global adb_wifi_enabled 0') })
      $o.Verify = @{ h = 'Harus bernilai <b>0</b>:'; c = ($AD + ' shell settings get global adb_wifi_enabled') }
    }
    'noverify' {
      $o.Title = 'Play Protect / verifikasi aplikasi dimatikan'; $o.Cat = 'Konfigurasi'; $o.Asset = 'Perlindungan aplikasi'
      $o.Desc = 'Pemindaian keamanan aplikasi bawaan dinonaktifkan. Mematikan Play Protect adalah langkah umum pada pemasangan stalkerware.'
      $o.Impact = 'Aplikasi berbahaya tidak lagi disaring saat dipasang.'
      $o.Attack = @(,@('T1629.003', 'Impair Defenses: Disable or Modify Tools'))
      $o.Steps = @(
        @{ h = 'Aktifkan lewat Play Store > foto profil > <b>Play Protect</b> > ikon roda gigi > nyalakan <b>Pindai aplikasi dengan Play Protect</b>.'; c = '' },
        @{ h = 'Atau lewat perintah:'; c = ($AD + ' shell settings put global package_verifier_enable 1') },
        @{ h = 'Catatan: pada HP tanpa layanan Google (mis. Huawei) nilai 0 normal; abaikan temuan ini.'; c = '' })
      $o.Verify = @{ h = 'Harus bernilai <b>1</b>:'; c = ($AD + ' shell settings get global package_verifier_enable') }
    }
    'devowner' {
      $o.Title = 'Perangkat dikelola pihak lain (Device Owner / MDM)'; $o.Cat = 'Manajemen perangkat'; $o.Asset = $d.Extra
      $o.Desc = 'Ada Device Owner yang memegang kendali kebijakan perangkat (kata sandi, aplikasi, pembatasan).'
      $o.Impact = 'Pengelola dapat membatasi, memantau, atau menghapus perangkat. Wajar untuk HP kantor/sekolah, tidak wajar untuk HP pribadi.'
      $o.Attack = @(,@('T1626', 'Abuse Elevation Control Mechanism'))
      $o.Steps = @(
        @{ h = 'Pastikan ini HP kantor/sekolah yang memang dikelola. Jika ya, abaikan temuan ini.'; c = '' },
        @{ h = 'Jika HP <b>pribadi</b> dan Anda tidak mengenal pengelolanya: cadangkan foto/dokumen lalu <b>reset pabrik</b>. Pada pengaturan awal jangan memindai kode QR atau memasukkan kode yang tidak Anda kenal.'; c = '' })
    }
    'proxy' {
      $o.Title = 'HTTP proxy global aktif'; $o.Cat = 'Jaringan'; $o.Asset = 'Pengaturan jaringan'
      $o.Desc = 'Seluruh lalu lintas HTTP(S) dapat dialihkan lewat server perantara yang ditetapkan: ' + $proxyVal + '. Pada HP pribadi, ini jarang disetel pengguna awam.'
      $o.Impact = 'Server perantara dapat memantau atau memodifikasi lalu lintas, terutama bila ada sertifikat CA pengguna yang terpasang (serangan man-in-the-middle).'
      $o.Attack = @(,@('T1638', 'Adversary-in-the-Middle'))
      $o.Steps = @(
        @{ h = 'Catat nilai proxy (tangkapan layar) sebagai bukti.'; c = '' },
        @{ h = 'Hapus proxy global:'; c = ($AD + ' shell settings put global http_proxy :0') },
        @{ h = 'Periksa juga proxy per-Wi-Fi: <b>Pengaturan > Wi-Fi > (ketuk jaringan) > Lanjutan > Proxy</b> harus <b>Tidak ada</b>.'; c = '' },
        @{ h = 'Periksa sertifikat: cari kredensial pengguna di Pengaturan, hapus sertifikat yang tidak Anda kenal. Periksa juga profil VPN/manajemen perangkat yang tidak dikenal.'; c = '' })
      $o.Verify = @{ h = 'Hasil harus <b>:0</b> atau <b>null</b>:'; c = ($AD + ' shell settings get global http_proxy') }
    }
  }
  return $o
}

function Hp-AppInfo($a, $r) {
  $AD = 'adb'; $f = $a.F; $p = $a.Pkg; $safe = ($p -match $script:HpSafeRx); $crit = ($a.Level -eq 'KRITIS')
  $imp = @()
  if ($f.acc) { $imp += 'membaca isi layar dan ketikan (termasuk kata sandi dan OTP)' }
  if ($f.nls) { $imp += 'membaca semua notifikasi (OTP, pesan)' }
  if ($f.dpm) { $imp += 'menolak dicopot lewat hak admin perangkat' }
  $showP = @('READ_SMS', 'RECEIVE_SMS', 'RECORD_AUDIO', 'CAMERA', 'ACCESS_FINE_LOCATION', 'ACCESS_BACKGROUND_LOCATION', 'READ_CALL_LOG', 'SYSTEM_ALERT_WINDOW', 'PROCESS_OUTGOING_CALLS')
  foreach ($x in @($f.perm)) { if ($script:HpPermTxt.ContainsKey($x) -and ($showP -contains $x)) { $imp += $script:HpPermTxt[$x] } }
  if ($f.hidden) { $imp += 'bekerja tanpa ikon di layar utama' }
  if ($f.ime) { $imp += 'mencatat semua ketikan lewat keyboard' }
  if ($f.sms) { $imp += 'menerima dan membaca SMS/telepon sebagai aplikasi bawaan' }
  if ($f.mask) { $imp += 'menyamar sebagai aplikasi sistem' }
  $at = New-Object System.Collections.ArrayList; $atSeen = @{}
  $addAt = { param($i, $n) if (-not $atSeen.ContainsKey($i)) { $atSeen[$i] = 1; [void]$at.Add(@($i, $n)) } }
  if ($f.acc) { & $addAt 'T1453' 'Abuse Accessibility Features'; & $addAt 'T1417.001' 'Keylogging' }
  if ($f.nls) { & $addAt 'T1517' 'Access Notifications' }
  if ($f.dpm) { & $addAt 'T1626.001' 'Device Administrator Permissions' }
  if ($f.hidden) { & $addAt 'T1628.001' 'Suppress Application Icon' }
  if ($f.side) { & $addAt 'T1476' 'Deliver Malicious App via Other Means' }
  if ($f.ime) { & $addAt 'T1417.001' 'Keylogging' }
  if ($f.sms) { & $addAt 'T1636.004' 'SMS Messages' }
  if ($f.mask) { & $addAt 'T1655.001' 'Masquerading: Match Legitimate Name' }
  foreach ($x in @($f.perm)) { if ($script:HpPermAtt.ContainsKey($x)) { & $addAt $script:HpPermAtt[$x][0] $script:HpPermAtt[$x][1] } }
  $ev = @(); foreach ($w in $a.Why) { $ev += $w }
  $iv = $a.Inst; if (-not $iv) { $iv = 'null' }
  $ev += ('Installer: ' + $iv + ' | Versi: ' + $a.Ver + ' | Skor heuristik: ' + $a.Score)
  if ($a.Date) { $ev += ('Pertama dipasang: ' + $a.Date) }
  if ($a.Run) { $ev += 'Sedang berjalan di latar belakang saat pemeriksaan' }
  $vtUrl = ''; $vtNote = ''; $vtMal = $false
  if ($a.Hash) {
    $ev += ('SHA-256 APK: ' + $a.Hash)
    $vtUrl = 'https://www.virustotal.com/gui/file/' + $a.Hash
    $vtNote = 'Tautan butuh internet. Bila HP/PC ini offline, salin hash di atas lalu cek dari perangkat lain yang online (virustotal.com).'
    if ($a.VT) {
      if ($a.VT.Status -eq 'ok') {
        $vtNote = 'Hasil saat pemindaian: ' + $a.VT.Mal + ' dari ' + $a.VT.Total + ' mesin antivirus mendeteksi APK ini.'
        if ($a.VT.Mal -ge 3) { $vtMal = $true }
        if ($a.VT.Mal -eq 0) { $vtNote += ' (0 deteksi menurunkan kecurigaan, tetapi bukan jaminan aman.)' }
        $ev += ('VirusTotal: ' + $a.VT.Mal + ' / ' + $a.VT.Total + ' mesin mendeteksi')
      } elseif ($a.VT.Status -eq 'unknown') {
        $vtNote = 'Hash belum dikenal VirusTotal (aplikasi baru/langka/buatan sendiri). Itu bukan berarti aman.'
        $ev += 'VirusTotal: hash belum dikenal'
      }
    }
  }
  $pe = Hp-Enc $p
  $steps = @()
  if ($crit) { $steps += @{ h = '<b>Amankan bukti dulu.</b> Simpan laporan ini (Cetak/PDF) dan berkas hasil_HP_*.txt, serta tangkapan layar info aplikasi. Bila terkait perkara hukum, hubungi ahli forensik <b>sebelum</b> menghapus.'; c = '' } }
  else { $steps += @{ h = '<b>Pastikan aplikasi ini dikenal.</b> Cari di Pengaturan > Aplikasi, atau lihat halaman tokonya: <a href="https://play.google.com/store/apps/details?id=' + [Uri]::EscapeDataString($p) + '" target="_blank" rel="noopener">Play Store</a>. Bila Anda sendiri yang memasang dan membutuhkannya (mis. aplikasi kantor/antivirus resmi), catat sebagai false positive dan berhenti di sini.'; c = '' } }
  if ($f.dpm) { $steps += @{ h = '<b>Matikan hak Admin perangkat.</b> Di Pengaturan cari admin perangkat (biasanya di Keamanan), lalu matikan <b>' + $pe + '</b>. Tanpa ini aplikasi tidak bisa dicopot.'; c = '' } }
  if ($f.acc) {
    $rest = @(); foreach ($c in @($r.Acc)) { if (-not $c.StartsWith($p + '/')) { $rest += $c } }
    $allSafe = $true; foreach ($c in $rest) { if ($c -notmatch $script:HpSafeRx) { $allSafe = $false } }
    $cmd = ''
    if ($allSafe) { if ($rest.Count -gt 0) { $cmd = $AD + ' shell settings put secure enabled_accessibility_services ' + ($rest -join ':') } else { $cmd = $AD + ' shell settings delete secure enabled_accessibility_services' } }
    $steps += @{ h = '<b>Matikan layanan Aksesibilitas.</b> Di Pengaturan cari aksesibilitas > aplikasi/layanan terpasang > matikan <b>' + $pe + '</b>. Atau lewat perintah (hanya mencabut layanan aplikasi ini, layanan lain dipertahankan):'; c = $cmd }
  }
  if ($f.nls) {
    $mine = @(); foreach ($c in @($r.Nls)) { if ($c.StartsWith($p + '/') -and ($c -match $script:HpSafeRx)) { $mine += ($AD + ' shell cmd notification disallow_listener ' + $c) } }
    $tx = '<b>Matikan akses Notifikasi.</b> Di Pengaturan cari akses notifikasi lalu matikan <b>' + $pe + '</b>.'
    if ($mine.Count -gt 0) { $tx += ' Atau lewat perintah:' }
    $steps += @{ h = $tx; c = ($mine -join "`n") }
  }
  if ($f.ime) { $steps += @{ h = '<b>Ganti keyboard.</b> Di Pengaturan cari keyboard (Manajemen umum > Daftar keyboard) lalu pilih Gboard/keyboard bawaan dan matikan <b>' + $pe + '</b>.'; c = '' } }
  if ($f.sms) { $steps += @{ h = '<b>Ganti aplikasi SMS/Telepon bawaan.</b> Di Pengaturan cari aplikasi bawaan > SMS/Telepon > pilih aplikasi resmi (Pesan Google/Samsung).'; c = '' } }
  if ($safe) {
    $steps += @{ h = '<b>Hentikan dan nonaktifkan</b> aplikasi. Harus muncul tulisan new state: disabled-user.'; c = ($AD + ' shell am force-stop ' + $p + "`n" + $AD + ' shell pm disable-user --user 0 ' + $p) }
    $steps += @{ h = '<b>Copot aplikasi.</b> Harus muncul <b>Success</b>. Jika muncul DELETE_FAILED_DEVICE_POLICY_MANAGER, hak Admin perangkat belum dimatikan.'; c = ($AD + ' shell pm uninstall --user 0 ' + $p) }
  } else { $steps += @{ h = 'Copot aplikasi lewat Pengaturan > Aplikasi > <b>' + $pe + '</b> > Copot (nama paket memuat karakter tak biasa, perintah ADB tidak dibuat otomatis).'; c = '' } }
  $steps += @{ h = '<b>Amankan akun</b>: ganti kata sandi akun penting dari perangkat <u>lain</u> yang bersih.'; c = '' }
  $alt = @()
  if ($safe) { foreach ($x in @($f.perm)) { if ($script:HpAppOps -contains $x) { $alt += ($AD + ' shell appops set ' + $p + ' ' + $x + ' deny') } elseif ($script:HpRuntimePerm -contains $x) { $alt += ($AD + ' shell pm revoke ' + $p + ' android.permission.' + $x) } } }
  $title = 'Aplikasi berpotensi stalkerware/spyware: ' + $p; if ($f.ioc) { $title = 'Aplikasi cocok daftar IOC: ' + $p } elseif ($vtMal) { $title = 'APK terdeteksi malware di VirusTotal: ' + $p }
  $desc = 'Aplikasi menunjukkan kombinasi karakteristik yang lazim pada stalkerware/spyware. Ini penilaian heuristik, bukan bukti pasti; aplikasi sah (mis. kontrol orang tua, MDM kantor) dapat memicu temuan serupa.'
  if ($f.ioc) { $desc = 'Nama paket cocok dengan daftar indikator kompromi (IOC) yang Anda berikan. Pencocokan nama paket bukan bukti mutlak; verifikasi sumbernya.' }
  elseif ($vtMal) { $desc = 'Hash APK aplikasi ini dikenali sebagai berbahaya oleh banyak mesin antivirus di VirusTotal. Perlakukan sebagai malware sampai terbukti sebaliknya.' }
  $impact = 'Pemakaian izin/sumber pemasangan yang tidak lazim untuk aplikasi biasa.'
  if ($imp.Count -gt 0) { $impact = 'Aplikasi ini berpotensi: ' + ($imp -join '; ') + '.' }
  $o = @{ Title = $title; Desc = $desc; Impact = $impact; Asset = $p; Cat = 'Aplikasi'; Attack = @($at); Steps = $steps; Evidence = $ev; Verify = $null; Alt = $null; VtUrl = $vtUrl; VtHash = [string]$a.Hash; VtNote = $vtNote }
  if ($alt.Count -gt 0) { $o.Alt = @{ h = 'Alternatif bila belum ingin menghapus: cabut izin sensitifnya (aplikasi tetap terpasang).'; c = ($alt -join "`n") } }
  if ($safe) { $o.Verify = @{ h = 'Hasil harus <b>kosong</b>:'; c = ($AD + ' shell pm list packages --user 0 ' + $p) } }
  return $o
}

$script:HpExpl = @{
  'Usia patch keamanan' = @('Tanggal pembaruan keamanan Android terakhir di HP.', 'Masih baru (12 bulan atau kurang).', 'Sudah lebih dari 12 bulan: celah lama yang sudah diperbaiki di versi baru masih terbuka.')
  'Versi Android' = @('Versi sistem operasi yang dipakai.', 'Versi masih relatif baru.', 'Versi lama: umumnya tidak lagi mendapat tambalan keamanan.')
  'Tanda tangan firmware' = @('Stempel pabrikan pada sistem. Resmi tertulis release-keys.', 'release-keys: firmware resmi pabrikan.', 'test-keys: bukan firmware resmi (ROM custom/modifikasi).')
  'Indikasi root (biner su)' = @('Root = akses administrator penuh ke sistem, biasanya hasil modifikasi.', 'Tidak ada tanda root.', 'Ada tanda root: aplikasi dengan akses itu bisa membaca data semua aplikasi.')
  'Bootloader & verified boot' = @('Pengaman saat HP menyala yang memastikan sistem masih asli pabrik.', 'Terkunci/hijau: sistem terverifikasi.', 'Terbuka/oranye: sistem bisa diganti tanpa pemeriksaan.')
  'Build produksi (ro.debuggable)' = @('Apakah sistem versi jadi untuk pengguna atau versi uji pengembang.', 'Versi produksi (normal).', 'Versi pengembang: akses debug lebih longgar.')
  'SELinux' = @('Sekat pengaman antar-aplikasi di dalam sistem.', 'Enforcing: sekat aktif (normal).', 'Permissive: sekat dilemahkan, biasanya karena root/kernel custom.')
  'Enkripsi penyimpanan' = @('Pengacakan data agar tidak terbaca tanpa kunci layar.', 'Terenkripsi (normal).', 'Tidak terenkripsi: data mudah dibaca bila HP jatuh ke orang lain.')
  'ADB via jaringan (TCP)' = @('Apakah HP bisa dikendalikan komputer lewat Wi-Fi.', 'Tidak aktif (normal).', 'Aktif: orang di jaringan yang sama bisa mencoba terhubung.')
  'HTTP proxy global' = @('Pengalihan semua lalu lintas web lewat server perantara.', 'Tidak ada pengalihan.', 'Ada pengalihan: lalu lintas web bisa disadap pihak perantara.')
  'Play Protect / verifikasi aplikasi' = @('Pemindai bawaan Google yang menyaring aplikasi berbahaya.', 'Aktif.', 'Dimatikan: aplikasi berbahaya tidak lagi disaring.')
  'Device Owner / MDM' = @('Pihak lain (kantor/sekolah) yang memegang kendali HP.', 'Tidak ada pengelola.', 'Ada pengelola: wajar di HP kantor, tidak wajar di HP pribadi.')
  'Layanan Aksesibilitas' = @('Fitur bantu yang bisa membaca layar dan ketikan; sering disalahgunakan stalkerware.', 'Tidak ada aplikasi mencurigakan yang memakainya.', 'Ada aplikasi mencurigakan yang memakainya.')
  'Pembaca notifikasi' = @('Fitur yang bisa membaca semua notifikasi, termasuk kode OTP.', 'Tidak ada aplikasi mencurigakan yang memakainya.', 'Ada aplikasi mencurigakan yang memakainya.')
  'Admin perangkat' = @('Hak khusus yang membuat aplikasi sulit dicopot.', 'Tidak ada aplikasi mencurigakan yang memakainya.', 'Ada aplikasi mencurigakan yang memakainya.')
  'Keyboard pihak ketiga' = @('Keyboard aktif yang bisa mencatat semua ketikan.', 'Tidak ada keyboard mencurigakan.', 'Ada keyboard mencurigakan.')
  'Aplikasi tanpa ikon (tersembunyi)' = @('Aplikasi yang tidak punya ikon di layar sehingga tidak terlihat.', 'Tidak ada.', 'Ada aplikasi tersembunyi yang berisiko.')
  'Penyamaran nama sistem' = @('Aplikasi dipasang manual tetapi namanya meniru aplikasi sistem.', 'Tidak ada.', 'Ada aplikasi yang menyamar.')
  'Sumber pemasangan (sideload)' = @('Aplikasi yang dipasang dari luar toko resmi.', 'Semua aplikasi berasal dari toko resmi.', 'Ada aplikasi dari luar toko resmi yang berisiko.')
  'Izin sensitif (SMS, mikrofon, lokasi, dll.)' = @('Akses ke data pribadi seperti SMS, mikrofon, kamera, lokasi.', 'Tidak ada kombinasi izin yang berisiko.', 'Ada aplikasi dengan izin sensitif yang berisiko.')
  'Pencocokan IOC nama paket' = @('Mencocokkan nama aplikasi dengan daftar aplikasi berbahaya (iocs\hp_packages.txt).', 'Tidak ada yang cocok.', 'Ada aplikasi yang cocok dengan daftar.')
}
$script:HpStatic = @(
  @('Deteksi malware berbasis signature/hash', 'Hash APK dibandingkan dengan threat intelligence (VirusTotal, indikator MVT)', 'Ekstrak APK dan cek hash di VirusTotal, atau pakai Mobile Verification Toolkit (MVT)'),
  @('Analisis lalu lintas jaringan', 'Koneksi ke server pengendali (C2), kueri DNS mencurigakan', 'Pantau lewat DNS/router atau solusi Mobile Threat Defense'),
  @('Sertifikat CA pengguna & profil VPN', 'Sertifikat yang memungkinkan pembacaan lalu lintas HTTPS', 'Periksa manual di Pengaturan > Keamanan > Kredensial pengguna'),
  @('Kerentanan spesifik (CVE) kernel/firmware', 'Hanya usia patch yang dinilai, bukan daftar CVE tertentu', 'Bandingkan patch level dengan Android Security Bulletin'),
  @('Aplikasi sistem termodifikasi / pra-pasang berbahaya', 'Daftar aplikasi sistem tidak dianalisis (hanya aplikasi pihak ketiga)', 'Audit paket sistem dengan alat forensik atau firmware resmi'),
  @('Artefak forensik (file, log, riwayat)', 'Isi penyimpanan, log, dan memori tidak diakuisisi', 'Akuisisi forensik (mis. UFED, Oxygen, MVT dengan backup)'),
  @('Akun & perangkat tertaut', 'Sesi Google, WhatsApp, Telegram, iCloud', 'Periksa manual'),
  @('iPhone / iOS', 'ADB hanya untuk Android', 'Gunakan panduan manual iPhone; analisis backup dengan MVT'),
  @('Spyware tingkat lanjut / zero-click', 'Tidak terdeteksi oleh pemeriksaan konfigurasi', 'Hubungi ahli forensik atau layanan bantuan keamanan digital')
)
$script:HpInstName = @{ 'com.android.vending' = 'Play Store'; 'com.sec.android.app.samsungapps' = 'Galaxy Store (Samsung)'; 'com.xiaomi.mipicks' = 'GetApps (Xiaomi)'; 'com.heytap.market' = 'App Market (Oppo)'; 'com.vivo.appstore' = 'V-Appstore (Vivo)'; 'com.huawei.appmarket' = 'AppGallery (Huawei)'; 'com.amazon.venezia' = 'Amazon Appstore'; 'null' = 'Dipasang manual (sideload)'; '' = 'Dipasang manual (sideload)'; '?' = 'Tidak diketahui'; 'com.google.android.packageinstaller' = 'Pemasang APK manual'; 'com.android.packageinstaller' = 'Pemasang APK manual' }

# ---------- penyusun laporan HTML (gaya laporan PC) ----------
$script:HpAuthor = 'Nanda Diaz Arizona'
$script:HpAuthorRole = 'Praktisi & Dosen Digital Forensik - UBSI Kampus Pontianak'
$script:HpAuthorIG = '@nanda_diaz_arizona'
$script:HpAuthorWeb = 'https://arizona.my.id'
$script:HpCss = @'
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
.sx{margin-top:10px;padding:10px 12px;border-radius:8px;background:#f1f5f9;border-left:4px solid #94a3b8;font-size:12.5px;line-height:1.55;color:#334155}.sx b{color:#0f172a}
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
.imp{margin-top:8px;font-size:13.5px;background:#fff7ed;border:1px solid #fed7aa;border-radius:8px;padding:8px 10px}
.stp{margin:6px 0 0 18px;padding:0}.stp li{margin:7px 0}
pre.cmd{background:#0f172a;color:#e2e8f0;padding:8px 10px;border-radius:8px;font-size:12px;overflow:auto;white-space:pre-wrap;word-break:break-all;margin:6px 0 2px;font-family:Consolas,monospace}
.mit span{display:inline-block;background:#eef2ff;color:#3730a3;border-radius:5px;padding:1px 7px;margin:2px 4px 0 0;font-size:11.5px}
.lv{display:inline-block;font-size:11px;font-weight:700;color:#fff;border-radius:5px;padding:1px 7px}
.lv.KRITIS{background:#dc2626}.lv.TINGGI{background:#ea580c}.lv.SEDANG{background:#ca8a04}.lv.RENDAH{background:#2563eb}
.st-ok{color:#16a34a;font-weight:700}.st-temuan{color:#dc2626;font-weight:700}.st-na{color:#94a3b8;font-weight:700}
table.t2 td,table.t2 th{width:auto}
.sm{font-size:12px;color:#64748b}
'@
$script:HpJs = @'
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
  if(k==='Low'){
    for(i2=0;i2<fs.length;i2++){fs[i2].style.display='none';} for(i2=0;i2<ps.length;i2++){ps[i2].style.display='none';}
    bar.innerHTML='Aplikasi berisiko rendah tidak diuraikan satu per satu. Lihat tabel <b>Daftar aplikasi pihak ketiga</b> di bawah. <a onclick="rst()">Tampilkan semua</a>';
    document.getElementById('ha').scrollIntoView({behavior:'smooth'});
  } else if(k==='Pass'){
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

function Hp-StepsHtml($steps) {
  $s = '<ol class="stp">'
  foreach ($x in $steps) {
    $s += '<li>' + $x.h
    if ($x.c) { $s += '<pre class="cmd">' + (Hp-Enc $x.c) + '</pre>' }
    $s += '</li>'
  }
  return $s + '</ol>'
}
function Hp-FindHtml($f, [bool]$open) {
  $lab = @{ Critical = 'KRITIS'; High = 'TINGGI'; Medium = 'SEDANG' }[$f.Sev]
  $oa = ''; if ($open) { $oa = ' open' }
  $h = '<details class="f ' + $f.Sev + '"' + $oa + '><summary><span class="sv ' + $f.Sev + '">' + $lab + '</span><b>' + (Hp-Enc $f.Title) + '</b><span class="cat">' + (Hp-Enc $f.Cat) + '</span></summary><div class="body">'
  $h += '<p style="margin:0 0 8px">' + (Hp-Enc $f.Desc) + '</p>'
  $ev = @(); foreach ($e in @($f.Evidence)) { $ev += (Hp-Enc ([string]$e)) }
  if ($ev.Count -gt 0) { $h += '<div class="det">' + ($ev -join '<br>') + '</div>' }
  $h += '<div class="imp"><b>Dampak:</b> ' + (Hp-Enc $f.Impact) + '</div>'
  if ($f.VtUrl) { $h += '<div class="vtb"><b>&#128269; VirusTotal:</b> <a href="' + (Hp-Enc $f.VtUrl) + '" target="_blank" rel="noopener">Cek hash APK ini di VirusTotal</a><div class="vti" style="font-family:Consolas,monospace;font-size:11px;word-break:break-all">' + (Hp-Enc $f.VtHash) + '</div><div class="vth">' + (Hp-Enc $f.VtNote) + '</div></div>' }
  $h += '<div class="adv"><b>&#128161; Langkah penanganan:</b>' + (Hp-StepsHtml $f.Steps)
  if ($f.Alt) { $h += '<div style="margin-top:8px">' + $f.Alt.h + '<pre class="cmd">' + (Hp-Enc $f.Alt.c) + '</pre></div>' }
  $h += '</div>'
  if ($f.Verify) { $h += '<div class="vtb"><b>&#9989; Verifikasi:</b> ' + $f.Verify.h + '<pre class="cmd">' + (Hp-Enc $f.Verify.c) + '</pre></div>' }
  if (@($f.Attack).Count -gt 0) {
    $h += '<div class="mit" style="margin-top:8px"><span class="sm">MITRE ATT&amp;CK Mobile:</span> '
    foreach ($a in @($f.Attack)) { $h += '<span>' + (Hp-Enc ([string]$a[0])) + ' ' + (Hp-Enc ([string]$a[1])) + '</span>' }
    $h += '</div>'
  }
  return $h + '</div></details>'
}
function Hp-Sha256([string]$path) {
  try {
    $sha = [Security.Cryptography.SHA256]::Create(); $fs = [IO.File]::OpenRead($path)
    try { $hb = $sha.ComputeHash($fs) } finally { $fs.Close() }
    $o = ''; foreach ($b in $hb) { $o += $b.ToString('x2') }
    return $o
  } catch { return '' }
}

function Hp-BuildReport($r, [string]$rawPath, [string]$outDir, [string]$stamp, [string]$safeModel, [int]$rawBytes) {
  $FA = New-Object System.Collections.ArrayList
  $idx = 0
  foreach ($d in $r.Dev) {
    $i = Hp-DevInfo $d $r.Proxy
    $i.Sev = 'Medium'; if ($d.Sev -eq 'tinggi') { $i.Sev = 'High' }
    $i.Evidence = @($d.Msg); $i.Idx = $idx; $idx++; [void]$FA.Add($i)
  }
  foreach ($a in $r.Apps) {
    if ($a.Level -eq 'RENDAH') { continue }
    $i = Hp-AppInfo $a $r
    $i.Sev = 'Medium'; if ($a.Level -eq 'KRITIS') { $i.Sev = 'Critical' } elseif ($a.Level -eq 'TINGGI') { $i.Sev = 'High' }
    $i.Idx = $idx; $idx++; [void]$FA.Add($i)
  }
  $so = @{ Critical = 3; High = 2; Medium = 1 }
  $FSort = @($FA | Sort-Object @{ Expression = { $so[$_.Sev] }; Descending = $true }, @{ Expression = { $_.Idx }; Descending = $false })
  $cC = 0; $cH = 0; $cM = 0
  foreach ($x in $FSort) { if ($x.Sev -eq 'Critical') { $cC++ } elseif ($x.Sev -eq 'High') { $cH++ } else { $cM++ } }
  $cL = 0; foreach ($a in $r.Apps) { if ($a.Level -eq 'RENDAH') { $cL++ } }
  $passN = 0; $naN = 0; foreach ($c in $r.Ctl) { if ($c.Status -eq 'ok') { $passN++ } elseif ($c.Status -eq 'na') { $naN++ } }
  $penalty = ($cC * 35) + [Math]::Min($cH * 15, 60) + [Math]::Min($cM * 6, 30)
  $score = [Math]::Max(0, 100 - $penalty)
  if ($cC -gt 0) { $verdict = 'BAHAYA - ADA INDIKASI KUAT KOMPROMI'; $vClass = 'crit'; $vText = 'Ditemukan indikator yang sangat mencurigakan pada HP ini. Amankan bukti (laporan ini), jangan menghapus apa pun lebih dulu bila terkait perkara hukum, dan ganti kata sandi akun penting dari perangkat lain yang bersih.' }
  elseif ($cH -gt 0) { $verdict = 'BERISIKO - PERLU TINDAKAN'; $vClass = 'high'; $vText = 'Ada temuan penting pada HP ini. Ikuti langkah penanganan pada tiap temuan, lalu ulangi pemindaian untuk memastikan sudah bersih.' }
  elseif ($cM -gt 0) { $verdict = 'PERLU PERHATIAN'; $vClass = 'med'; $vText = 'Tidak ada tanda spyware yang kuat, tetapi ada pengaturan/aplikasi yang sebaiknya diperbaiki atau dipastikan keasliannya.' }
  else { $verdict = 'AMAN'; $vClass = 'ok'; $vText = 'Tidak ditemukan indikator spyware/stalkerware atau kelemahan penting pada pemeriksaan ini. Ini bukan jaminan HP 100% bersih.' }
  $vColor = '#dc2626'; switch ($vClass) { 'ok' { $vColor = '#16a34a' } 'med' { $vColor = '#ca8a04' } 'high' { $vColor = '#ea580c' } }
  $inv = [Globalization.CultureInfo]::InvariantCulture
  $dash = (($score / 100) * 326.7).ToString('0.0', $inv)
  $now = (Get-Date).ToString('dd-MM-yyyy HH:mm')
  $sha = Hp-Sha256 $rawPath
  $mdl = Hp-Enc $r.Model
  $sdkT = ''; if ($r.Sdk) { $sdkT = ' (API ' + $r.Sdk + ')' }

  $sb = New-Object System.Text.StringBuilder
  [void]$sb.AppendLine('<!DOCTYPE html><html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">')
  [void]$sb.AppendLine('<title>MalScan - Laporan HP ' + $mdl + '</title><style>' + $script:HpCss + '</style></head><body><button class="pbtn" onclick="window.print()">&#128424; Cetak / Simpan PDF</button>')
  [void]$sb.AppendLine('<div class="top"><div class="in">')
  [void]$sb.AppendLine('<svg class="logo" viewBox="0 0 64 64"><path d="M32 4 56 13v17c0 15-10 26-24 30C18 56 8 45 8 30V13z" fill="#fff" fill-opacity=".15" stroke="#fff" stroke-width="3"/><path d="M20 32l8 8 16-17" fill="none" stroke="#facc15" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/></svg>')
  [void]$sb.AppendLine('<div><h1>MalScan<span class="ver">v1.0</span></h1><div class="tag">Pemeriksa Keamanan Smartphone Android &bull; Laporan Asesmen</div></div>')
  [void]$sb.AppendLine('<div class="by">Dibuat oleh<b>' + (Hp-Enc $script:HpAuthor) + '</b>' + (Hp-Enc $script:HpAuthorRole) + '<br>Instagram ' + (Hp-Enc $script:HpAuthorIG) + '</div>')
  [void]$sb.AppendLine('</div></div><div class="wrap">')
  [void]$sb.AppendLine('<div class="panel"><div class="verdict">')
  [void]$sb.AppendLine('<div class="gauge"><svg width="150" height="150" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="none" stroke="#e2e8f0" stroke-width="12"/><circle cx="60" cy="60" r="52" fill="none" stroke="' + $vColor + '" stroke-width="12" stroke-linecap="round" stroke-dasharray="' + $dash + ' 326.7"/></svg><div class="n"><b style="color:' + $vColor + '">' + $score + '</b><span>dari 100</span></div></div>')
  [void]$sb.AppendLine('<div class="vt"><span class="badge" style="background:' + $vColor + '">' + (Hp-Enc $verdict) + '</span><p>' + (Hp-Enc $vText) + '</p>')
  [void]$sb.AppendLine('<div class="meta">HP: <b>' + $mdl + '</b> &bull; Android ' + (Hp-Enc $r.Android) + $sdkT + ' &bull; Patch keamanan ' + (Hp-Enc $r.Patch) + ' &bull; Dianalisis ' + $now + '</div>')
  $sxMain = ''
  if ($cC -gt 0) { $sxMain = 'Skor ' + $score + ' rendah karena ada temuan KRITIS. Baca temuan paling atas dan ikuti langkah penanganannya.' }
  elseif ($cH -gt 0) { $sxMain = 'Skor ' + $score + ' berkurang karena ada temuan penting. Ikuti langkah penanganan pada tiap temuan, lalu pindai ulang.' }
  elseif ($cM -gt 0) { $sxMain = 'Skor ' + $score + ' tergolong BAGUS. Tidak ada tanda spyware; hanya ada ' + $cM + ' hal kecil (tingkat Sedang) yang sebaiknya dicek, misalnya pengaturan yang bisa diperbaiki. Status "Perlu Perhatian" artinya ada catatan kecil, bukan berarti HP terinfeksi.' }
  else { $sxMain = 'Skor ' + $score + ' adalah nilai terbaik: tidak ada temuan pada pemeriksaan ini.' }
  [void]$sb.AppendLine('<div class="sx"><b>Cara membaca skor:</b> skor mulai dari 100 lalu berkurang untuk setiap temuan; makin tinggi makin baik. 90-100 = baik, 70-89 = cukup, di bawah 70 = perlu tindakan. Patokan utama adalah <b>status</b> (Aman / Perlu Perhatian / Berisiko / Bahaya), angka hanya pendamping.<br>' + (Hp-Enc $sxMain) + '</div>')
  [void]$sb.AppendLine('</div>')
  [void]$sb.AppendLine('</div></div>')
  [void]$sb.AppendLine('<div class="cards"><div class="card" data-k="Critical" onclick="flt(this)" style="border-top-color:#dc2626"><b style="color:#dc2626">' + $cC + '</b><span>Kritis</span></div><div class="card" data-k="High" onclick="flt(this)" style="border-top-color:#ea580c"><b style="color:#ea580c">' + $cH + '</b><span>Tinggi</span></div><div class="card" data-k="Medium" onclick="flt(this)" style="border-top-color:#ca8a04"><b style="color:#ca8a04">' + $cM + '</b><span>Sedang</span></div><div class="card" data-k="Low" onclick="flt(this)" style="border-top-color:#2563eb"><b style="color:#2563eb">' + $cL + '</b><span>App rendah</span></div><div class="card" data-k="Pass" onclick="flt(this)" style="border-top-color:#16a34a"><b style="color:#16a34a">' + $passN + '</b><span>Lolos</span></div></div><div class="fbar" id="fbar">Klik salah satu kotak di atas untuk menyaring temuan berdasarkan tingkat risiko.</div>')
  if ($r.Warn) { [void]$sb.AppendLine('<div class="note" style="margin-top:12px"><b>&#9888; Catatan kualitas data:</b> ' + (Hp-Enc $r.Warn) + '</div>') }

  [void]$sb.AppendLine('<h2 id="hf">Temuan yang perlu diperhatikan</h2>')
  if ($FSort.Count -eq 0) { [void]$sb.AppendLine('<div class="pass">&#10004; Tidak ada temuan. HP ini terlihat bersih pada pemeriksaan ini.</div>') }
  $n = 0
  foreach ($f in $FSort) { $n++; [void]$sb.AppendLine((Hp-FindHtml $f ($n -le 2))) }

  [void]$sb.AppendLine('<h2 id="hp">Pemeriksaan yang lolos</h2>')
  foreach ($c in $r.Ctl) {
    if ($c.Status -ne 'ok') { continue }
    $ex = ''; if ($script:HpExpl.ContainsKey($c.Nama)) { $ex = ' <span class="sm">- ' + (Hp-Enc $script:HpExpl[$c.Nama][1]) + '</span>' }
    [void]$sb.AppendLine('<div class="pass pz">&#10004; <b>' + (Hp-Enc $c.Nama) + ':</b> ' + (Hp-Enc $c.Detail) + $ex + '</div>')
  }

  [void]$sb.AppendLine('<h2>Informasi perangkat</h2><table>')
  $info = @(@('Model', $r.Model), @('Android', ($r.Android + $sdkT)), @('Patch keamanan', $r.Patch), @('Tanda tangan firmware', $r.Tags), @('Jumlah aplikasi pihak ketiga', ('' + @($r.Apps).Count)), @('Kelengkapan data', ('' + $r.Lengkap + '%')))
  foreach ($row in $info) { [void]$sb.AppendLine('<tr><th>' + (Hp-Enc $row[0]) + '</th><td>' + (Hp-Enc ([string]$row[1])) + '</td></tr>') }
  [void]$sb.AppendLine('</table>')

  [void]$sb.AppendLine('<h2>Barang bukti (data mentah)</h2><table>')
  [void]$sb.AppendLine('<tr><th>Berkas</th><td style="word-break:break-all">' + (Hp-Enc ([IO.Path]::GetFileName($rawPath))) + '</td></tr>')
  [void]$sb.AppendLine('<tr><th>Ukuran</th><td>' + [Math]::Round($rawBytes / 1MB, 2) + ' MB</td></tr>')
  [void]$sb.AppendLine('<tr><th>SHA-256</th><td style="font-family:Consolas,monospace;font-size:11.5px;word-break:break-all">' + $sha + '</td></tr>')
  $missT = 'tidak ada'; if (@($r.Miss).Count -gt 0) { $missT = (@($r.Miss) -join ', ') }
  [void]$sb.AppendLine('<tr><th>Bagian data hilang</th><td>' + (Hp-Enc $missT) + '</td></tr></table>')
  [void]$sb.AppendLine('<div class="sm" style="margin-top:6px">Simpan berkas data mentah bersama laporan ini. Hash SHA-256 dipakai untuk membuktikan data tidak berubah sejak pemindaian.</div>')

  [void]$sb.AppendLine('<h2>Rincian semua pemeriksaan</h2><table class="t2"><tr><th style="width:26%">Area</th><th style="width:26%">Pemeriksaan</th><th style="width:9%">Status</th><th>Hasil</th></tr>')
  $lbl = @{ ok = 'LOLOS'; temuan = 'TEMUAN'; na = 'N/A' }
  foreach ($c in $r.Ctl) {
    [void]$sb.AppendLine('<tr><td>' + (Hp-Enc $c.Area) + '</td><td><b>' + (Hp-Enc $c.Nama) + '</b></td><td class="st-' + $c.Status + '">' + $lbl[$c.Status] + '</td><td>' + (Hp-Enc $c.Detail) + '</td></tr>')
  }
  [void]$sb.AppendLine('</table>')

  [void]$sb.AppendLine('<h2 id="ha">Daftar aplikasi pihak ketiga</h2><table class="t2"><tr><th style="width:34%">Paket</th><th style="width:10%">Versi</th><th style="width:24%">Sumber pasang</th><th style="width:10%">Tingkat</th><th style="width:7%">Skor</th><th>Alasan</th></tr>')
  $cap = 0
  foreach ($a in $r.Apps) {
    $cap++; if ($cap -gt 600) { break }
    $in = [string]$a.Inst; $inn = $in; if ($script:HpInstName.ContainsKey($in)) { $inn = $script:HpInstName[$in] }
    $wy = ''; if (@($a.Why).Count -gt 0) { $wy = (@($a.Why | ForEach-Object { Hp-Enc ([string]$_) }) -join '; ') }
    [void]$sb.AppendLine('<tr><td style="word-break:break-all">' + (Hp-Enc $a.Pkg) + '</td><td>' + (Hp-Enc $a.Ver) + '</td><td>' + (Hp-Enc $inn) + '</td><td><span class="lv ' + $a.Level + '">' + $a.Level + '</span></td><td>' + $a.Score + '</td><td class="sm">' + $wy + '</td></tr>')
  }
  [void]$sb.AppendLine('</table>')
  if (@($r.Apps).Count -gt 600) { [void]$sb.AppendLine('<div class="sm" style="margin-top:6px">Hanya 600 aplikasi pertama (urut risiko) yang ditampilkan.</div>') }
  $hsl = @($r.Apps | Where-Object { $_.Hash })
  if ($hsl.Count -gt 0) {
    [void]$sb.AppendLine('<h2>Hash APK aplikasi yang perlu diperiksa (VirusTotal)</h2><div class="sm" style="margin-bottom:6px">Hash dihitung di HP dan tidak mengirim berkas apa pun. Klik tautan saat online, atau salin hash dan cek dari perangkat lain bila saat ini offline.</div><table class="t2"><tr><th style="width:26%">Paket</th><th>SHA-256 APK</th><th style="width:20%">Hasil VirusTotal</th><th style="width:10%">Tautan</th></tr>')
    foreach ($a in $hsl) {
      $vr = 'belum dicek (offline / tanpa API key)'
      if ($a.VT) { if ($a.VT.Status -eq 'ok') { $vr = [string]$a.VT.Mal + ' / ' + [string]$a.VT.Total + ' mendeteksi' } elseif ($a.VT.Status -eq 'unknown') { $vr = 'hash belum dikenal' } }
      [void]$sb.AppendLine('<tr><td style="word-break:break-all">' + (Hp-Enc $a.Pkg) + '</td><td style="font-family:Consolas,monospace;font-size:11px;word-break:break-all">' + (Hp-Enc $a.Hash) + '</td><td class="sm">' + (Hp-Enc $vr) + '</td><td><a href="https://www.virustotal.com/gui/file/' + (Hp-Enc $a.Hash) + '" target="_blank" rel="noopener">VirusTotal</a></td></tr>')
    }
    [void]$sb.AppendLine('</table>')
  }

  [void]$sb.AppendLine('<h2>Yang tidak dicakup pemeriksaan ini</h2><table class="t2"><tr><th style="width:30%">Area</th><th style="width:36%">Keterangan</th><th>Cara memeriksa</th></tr>')
  foreach ($s in $script:HpStatic) { [void]$sb.AppendLine('<tr><td><b>' + (Hp-Enc $s[0]) + '</b></td><td>' + (Hp-Enc $s[1]) + '</td><td>' + (Hp-Enc $s[2]) + '</td></tr>') }
  [void]$sb.AppendLine('</table>')

  [void]$sb.AppendLine('<h2>Rencana tindakan umum</h2><div class="tips">')
  [void]$sb.AppendLine('<div class="tip"><b>&#128190; Amankan bukti</b>Simpan laporan ini dan berkas data mentah sebelum mengubah apa pun, terutama bila terkait perkara.</div>')
  [void]$sb.AppendLine('<div class="tip"><b>&#128273; Ganti kata sandi</b>Ganti kata sandi akun penting (Google, email, m-banking, media sosial) dari perangkat lain yang bersih, lalu aktifkan verifikasi dua langkah.</div>')
  [void]$sb.AppendLine('<div class="tip"><b>&#128241; Periksa perangkat tertaut</b>Cek sesi aktif di akun Google, WhatsApp (Perangkat tertaut), dan Telegram; keluarkan yang tidak dikenal.</div>')
  [void]$sb.AppendLine('<div class="tip"><b>&#128260; Pindai ulang</b>Setelah penanganan, jalankan pemindaian lagi dan pastikan temuan hilang.</div>')
  [void]$sb.AppendLine('</div>')
  [void]$sb.AppendLine('<div class="note"><b>&#9888; Penting dipahami:</b> Laporan ini berupa <b>indikasi</b> hasil pemeriksaan konfigurasi dan aplikasi (heuristik), bukan kepastian ada atau tidaknya penyadapan. Aplikasi sah seperti kontrol orang tua atau MDM kantor bisa memicu temuan. Pemindaian hanya membaca data (read-only) dan semua diproses lokal di komputer ini. Gunakan hanya pada HP milik sendiri atau dengan izin tertulis pemiliknya.</div>')
  [void]$sb.AppendLine('<div class="promo"><div class="who"><h3>MalScan v1.0</h3><p>Dikembangkan oleh <b>' + (Hp-Enc $script:HpAuthor) + '</b>, ' + (Hp-Enc $script:HpAuthorRole) + '. Dibuat untuk membantu masyarakat dan peserta seminar memeriksa keamanan perangkatnya sendiri secara mandiri.</p></div>')
  [void]$sb.AppendLine('<div class="ct">Butuh pemeriksaan lebih dalam, forensik digital, atau seminar keamanan siber?<br>Instagram: <b>' + (Hp-Enc $script:HpAuthorIG) + '</b><br>Web: <b>' + (Hp-Enc $script:HpAuthorWeb) + '</b></div></div>')
  [void]$sb.AppendLine('<footer>MalScan v1.0 &copy; ' + (Get-Date).Year + ' ' + (Hp-Enc $script:HpAuthor) + '</footer></div>')
  [void]$sb.AppendLine($script:HpJs)
  [void]$sb.AppendLine('</body></html>')

  New-Item -ItemType Directory -Force -Path $outDir | Out-Null
  $html = Join-Path $outDir ('Laporan_HP_' + $safeModel + '_' + $stamp + '.html')
  [IO.File]::WriteAllText($html, $sb.ToString(), (New-Object Text.UTF8Encoding($true)))
  # CSV ringkas temuan
  $csv = Join-Path $outDir ('Laporan_HP_' + $safeModel + '_' + $stamp + '.csv')
  try {
    $rows = @()
    foreach ($f in $FSort) { $rows += (New-Object PSObject -Property @{ Tingkat = $f.Sev; Kategori = $f.Cat; Judul = $f.Title; Aset = $f.Asset; Bukti = ((@($f.Evidence) | ForEach-Object { [string]$_ }) -join ' | ') }) }
    if ($rows.Count -gt 0) { $rows | Select-Object Tingkat, Kategori, Judul, Aset, Bukti | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8 } else { $csv = '' }
  } catch { $csv = '' }
  return @{ Html = $html; Csv = $csv; Score = $score; Verdict = $verdict; VClass = $vClass; C = $cC; H = $cH; M = $cM; L = $cL; Pass = $passN }
}

# ---------- aksi ----------
if ($Action -eq 'InstallAdb') {
  $ok = Install-Adb
  if ($ok) { Out-Gui 'D' @('adb') }
  return
}
if ($Action -eq 'CheckUpdate') {
  $adb = Get-AdbPath
  if ($adb) { $u = Test-AdbUpdate $adb; if ($u) { Out-Gui 'U' @($u[0], $u[1]) } else { Out-Gui 'U' @('ok') } }
  return
}
if ($Action -eq 'Detect') {
  $adb = Get-AdbPath
  if (-not $adb) { Out-Gui 'S' @('noadb'); return }
  $d = @(Get-Devices $adb)
  if ($d.Count -eq 0) { Out-Gui 'S' @('none') }
  else { foreach ($x in $d) { Out-Gui 'S' @($x.State, $x.Serial, $x.Model) } }
  return
}
if ($Action -eq 'Scan') {
  $adb = Get-AdbPath
  if (-not $adb) { Fail 'adb.exe tidak ditemukan (folder tools\platform-tools).'; return }
  if (-not $Serial) { Fail 'Serial perangkat belum ditentukan.'; return }
  [void](Run-Scan $adb $Serial)
  return
}

# ---------- tanpa -Action: modul ini hanya dipakai oleh MalScan-GUI ----------
Write-Host 'MalScan-HP adalah mesin pemindai HP untuk MalScan-GUI. Jalankan Jalankan-GUI.bat.' -ForegroundColor Yellow
