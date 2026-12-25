rule Trojan_Win32_RustyStealer_ME_2147907648_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/RustyStealer.ME!MTB"
        threat_id = "2147907648"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c7 45 fc 19 00 00 00 8b c3 0f b6 0e f7 75 fc 41 0f af cb 8a 44 15 d8 30 81 77 af 00 10 43}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_RustyStealer_GKP_2147943659_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/RustyStealer.GKP!MTB"
        threat_id = "2147943659"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {ff d3 8b 37 68 ?? ?? ?? ?? 56 ff 15 ?? ?? ?? ?? 85 c0 0f 84 ?? ?? ?? ?? 89 c7 68 ?? ?? ?? ?? 56 ff d0 89 44 24 ?? 68 ?? ?? ?? ?? 56 ff d7 89 44 24 ?? 68 ?? ?? ?? ?? 56 ff d7 89 44 24 ?? 68 ?? ?? ?? ?? 89 74 24 ?? 56 89 7c 24 ?? ff d7}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_RustyStealer_2147978812_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/RustyStealer!atmn"
        threat_id = "2147978812"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "32"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "schtasks" wide //weight: 5
        $x_5_2 = "/rl HIGHEST /f" wide //weight: 5
        $x_10_3 = "\\AppData\\Local\\WinDefender\\WinDefenderUpdate.exe" wide //weight: 10
        $x_7_4 = "/sc ONSTART" wide //weight: 7
        $x_5_5 = "/ru SYSTEM" wide //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_RustyStealer_2147978812_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/RustyStealer!atmn"
        threat_id = "2147978812"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "powershell.exe" wide //weight: 10
        $x_10_2 = "-NoProfile" wide //weight: 10
        $x_10_3 = "-NonInteractive" wide //weight: 10
        $x_10_4 = "-ExecutionPolicy Bypass" wide //weight: 10
        $x_10_5 = "-WindowStyle Hidden" wide //weight: 10
        $x_10_6 = {2d 00 46 00 69 00 6c 00 65 00 20 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 4c 00 6f 00 63 00 61 00 6c 00 5c 00 [0-5] 5c 00 61 00 64 00 64 00 5f 00 65 00 78 00 63 00 6c 00 2e 00 70 00 73 00 31 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_RustyStealer_2147978812_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/RustyStealer!atmn"
        threat_id = "2147978812"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "storm_launcher.pdb" ascii //weight: 1
        $x_1_2 = "where client.exefiddler everywher everywhere.exee" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_RustyStealer_2147978812_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/RustyStealer!atmn"
        threat_id = "2147978812"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "/still.rpc.Audio/RegisterAudioMachinestill.rpc.AudioRegisterAudioMachineService was not ready:" ascii //weight: 3
        $x_3_2 = "voice_2.pdb" ascii //weight: 3
        $x_2_3 = "libmp3lame.dllMZ" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_RustyStealer_2147978812_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/RustyStealer!atmn"
        threat_id = "2147978812"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "run the cookie grab on this machine, write report+json, exit" ascii //weight: 3
        $x_3_2 = "grab: firefox passwords:" ascii //weight: 3
        $x_3_3 = "SELECT origin_url, username_value, password_value FROM logins" ascii //weight: 3
        $x_3_4 = "COR_ENABLE_PROFILINGCOR_PROFILERCOR_PROFILER_PATH--dpapi-unwrap--abe-childphase 1: autorun registered" ascii //weight: 3
        $x_3_5 = "schtasks /create /tn $task /tr (\"'\" + $volpath + \"'\") /sc onlogon /rl highest /f | Out-Null" ascii //weight: 3
        $x_3_6 = "first run downloads the miner into the persistence folder" ascii //weight: 3
        $x_3_7 = "relaunched at logonxmr + rvn armed" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_RustyStealer_2147978812_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/RustyStealer!atmn"
        threat_id = "2147978812"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "X-Client-Token: %s" ascii //weight: 3
        $x_3_2 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) PWSH" ascii //weight: 3
        $x_3_3 = "update.buhdoc.com" wide //weight: 3
        $x_3_4 = "/dl/a8596bd2ce21f37d/a.exe" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

