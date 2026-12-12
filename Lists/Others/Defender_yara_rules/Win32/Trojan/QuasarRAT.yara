rule Trojan_Win32_QuasarRAT_A_2147893085_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/QuasarRAT.A!MTB"
        threat_id = "2147893085"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8b 45 f4 8b 44 85 d0 89 45 ec 8b 45 ec 89 04 24 e8 ?? ?? ?? ?? 89 45 e8 8d 45 cc 89 44 24 08 8b 45 e8 89 44 24 04 8b 45 ec 89 04 24 e8 ?? ?? ?? ?? 89 45 e4 83 7d e4}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_QuasarRAT_AMTB_2147938027_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/QuasarRAT!AMTB"
        threat_id = "2147938027"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "$exclusionPath = \"$env:APPDATA\\SecurityHealth\"" ascii //weight: 1
        $x_1_2 = "Add-MpPreference -ExclusionPath $exclusionPath" ascii //weight: 1
        $x_1_3 = "$outputFile = [System.IO.Path]::Combine($env:APPDATA, 'SecurityHealth', 'fontdrvhost.exe'" ascii //weight: 1
        $x_1_4 = "schtasks /create /tn \"DeleteSelf\" /tr \"powershell -Command Remove-Item -Path '$exePath' -Force\"" ascii //weight: 1
        $x_1_5 = "schtasks /run /tn \"DeleteSelf\"" ascii //weight: 1
        $x_1_6 = "schtasks /delete /tn \"DeleteSelf\" /f" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (4 of ($x*))
}

rule Trojan_Win32_QuasarRAT_AYA_2147940213_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/QuasarRAT.AYA!MTB"
        threat_id = "2147940213"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "141.98.7.51/stub/Shell.exe" ascii //weight: 2
        $x_1_2 = "XWORM NOT FIXED" ascii //weight: 1
        $x_1_3 = "powershell -inputformat none -outputformat none -NonInteractive -Command" ascii //weight: 1
        $x_1_4 = "Add-MpPreference -ExclusionPath C:\\Windows\\PowerShell" ascii //weight: 1
        $x_1_5 = "Injection completed!" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_QuasarRAT_DC_2147941678_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/QuasarRAT.DC!MTB"
        threat_id = "2147941678"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Process already elevated." ascii //weight: 1
        $x_1_2 = "get_PotentiallyVulnerablePasswords" ascii //weight: 1
        $x_1_3 = "GetKeyloggerLogsDirectory" ascii //weight: 1
        $x_1_4 = "set_PotentiallyVulnerablePasswords" ascii //weight: 1
        $x_1_5 = "BQuasar.Client.Extensions." ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_QuasarRAT_SK_2147954282_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/QuasarRAT.SK!MTB"
        threat_id = "2147954282"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {46 0f b6 4c 04 5c 4e 8d 14 00 41 83 e2 7f 45 31 ca 48 89 c1 83 e1 01 41 d3 e2 46 88 54 04 5c 48 83 f8 01 75 10}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_QuasarRAT_ABQ_2147958446_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/QuasarRAT.ABQ!MTB"
        threat_id = "2147958446"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8a 04 0f f6 d0 c0 c8 02 34 c5 88 04 0f 41 3b ca 72}  //weight: 5, accuracy: High
        $x_1_2 = "VirtualAllocEx" ascii //weight: 1
        $x_1_3 = "WriteProcessMemory" ascii //weight: 1
        $x_1_4 = "ResumeThread" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_QuasarRAT_GV_2147977785_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/QuasarRAT.GV!MTB"
        threat_id = "2147977785"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "main.getAESKey" ascii //weight: 1
        $x_1_2 = "main.getPayloadToken" ascii //weight: 1
        $x_1_3 = "main.decryptPayload" ascii //weight: 1
        $x_1_4 = "main.antiSandbox" ascii //weight: 1
        $x_1_5 = "main.download" ascii //weight: 1
        $x_1_6 = "main.download.deferwrap1" ascii //weight: 1
        $x_1_7 = "main.persist" ascii //weight: 1
        $x_1_8 = "main.hiddenAttr" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_QuasarRAT_2147982570_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/QuasarRAT!atmn"
        threat_id = "2147982570"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "34"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "schtasks" wide //weight: 5
        $x_5_2 = "/rl HIGHEST /f" wide //weight: 5
        $x_7_3 = "Microsoft Edge" wide //weight: 7
        $x_10_4 = "\\AppData\\Roaming\\SubDir\\Edge.exe" wide //weight: 10
        $x_7_5 = "/sc ONLOGON" wide //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_QuasarRAT_2147982570_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/QuasarRAT!atmn"
        threat_id = "2147982570"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "90"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "powershell.exe" wide //weight: 10
        $x_10_2 = "-WindowStyle Hidden" wide //weight: 10
        $x_10_3 = "QQB0AEwAbwBnAG8AbgAg" wide //weight: 10
        $x_10_4 = "AEEAbABsAG8AdwBTAHQAYQByAHQASQBmAE8AbgBCAGEAdAB0AGUAcgBpAGUAcwAg" wide //weight: 10
        $x_10_5 = "eQBcAEEAcABwAEQAYQB0AGEAXABSAG8AYQBtAGkAbgBnAFwA" wide //weight: 10
        $x_10_6 = "RQB4AGUAYwB1AHQAZQAg" wide //weight: 10
        $x_10_7 = "agAuAGIAYQB0ACIA " wide //weight: 10
        $x_10_8 = "YwBtAGQALgBlAHgAZQAn" wide //weight: 10
        $x_10_9 = "AFIAZQBnAGkAcwB0AGUAcgAtAFMAYwBoAGUAZAB1AGwAZQBkAFQAYQBzAGsA" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

