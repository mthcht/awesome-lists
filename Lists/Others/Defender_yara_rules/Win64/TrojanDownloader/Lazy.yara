rule TrojanDownloader_Win64_Lazy_RDA_2147835630_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Lazy.RDA!MTB"
        threat_id = "2147835630"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {b8 33 01 00 00 66 03 c2 66 33 c1}  //weight: 2, accuracy: High
        $x_2_2 = {48 63 c2 48 8d 4d ?? 48 03 c8 8d 42 ?? 30 01 ff c2 83 fa}  //weight: 2, accuracy: Low
        $x_1_3 = "wasd-" ascii //weight: 1
        $x_1_4 = "//cdn.discordapp.com/attachments" ascii //weight: 1
        $x_1_5 = "chrome.exe" ascii //weight: 1
        $x_1_6 = "Fortnite" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Lazy_E_2147926183_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Lazy.E!MTB"
        threat_id = "2147926183"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {d9 eb d9 fc 0f 31 48 c1 e2 20 48 0b c2 48 2b c1 49 3b c1}  //weight: 1, accuracy: High
        $x_1_2 = {49 ff ca 4d 33 db 48 ff c8 48 83 c4 08 5d c3}  //weight: 1, accuracy: High
        $x_1_3 = {3b c8 48 f7 d3 0f 42 c8 49 23 dc 49 8d 44 3d 00 8b f1 48 2b de 48 3b d8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Lazy_SX_2147962180_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Lazy.SX!MTB"
        threat_id = "2147962180"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {3a 2f 2f 00 c7 45 ?? 34 35 2e 39 c7 45 ?? 33 2e 32 30 c7 45 ?? 2e 36 31 00 c7 44 24 ?? 3a 35 34 36}  //weight: 30, accuracy: Low
        $x_10_2 = "schtasks /Create /TN \"MicrosoftEdgeUpdateTaskMachineCore\" /XML \"" ascii //weight: 10
        $x_5_3 = "lodik_task.xml" ascii //weight: 5
        $x_5_4 = "powershell.exe -WindowStyle Hidden -Command \"Start-Process '" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Lazy_SXA_2147965139_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Lazy.SXA!MTB"
        threat_id = "2147965139"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {f3 41 0f 6f 00 66 0f 6f ca 0f 57 c8 f3 41 0f 7f 08 f3 41 0f 6f 40 ?? 66 0f 6f ca 0f 57 c8 f3 41 0f 7f 48 ?? f3 41 0f 6f 40 ?? 66 0f 6f ca 0f 57 c8 f3 41 0f 7f 48 ?? f3 41 0f 6f 40 ?? 66 0f 6f ca 0f 57 c8 f3 41 0f 7f 48 ?? 49 83 c0 40 48 83 c2 40 48 3b d1}  //weight: 20, accuracy: Low
        $x_5_2 = "\\Screenshot album" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Lazy_MK_2147969956_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Lazy.MK!MTB"
        threat_id = "2147969956"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {bb 87 a9 2e 77 be ?? ?? ?? ?? b9 f0 69 00 00 4e 8a 06 30 d8 88 06 c1 c3 08 49}  //weight: 15, accuracy: Low
        $x_10_2 = {39 e7 b4 d2 20 cb f4 6b ad e9 32 7b 56 2e 77 87 6e 2b d3 5b e9 2e 76 87 a9 2e 9f ab a9 2e}  //weight: 10, accuracy: High
        $x_5_3 = "[1/4] installed (no execution). Starts at next sign-in." wide //weight: 5
        $x_3_4 = "[3/4] download bin: FAIL" wide //weight: 3
        $x_2_5 = "[2/4] main role, delay done" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Lazy_MK_2147969956_1
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Lazy.MK!MTB"
        threat_id = "2147969956"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "'cmd.exe /k powershell -ep bypass -file \"' + ps1path + '\"', \"REG_SZ\")" ascii //weight: 15
        $x_10_2 = "var ps1path = temp + \"\\\\\" + fso.GetTempName().replace(\".tmp\", \".ps1\");" ascii //weight: 10
        $x_5_3 = "shell.RegWrite(\"HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\SmartScreenEnabled\", \"Off\", \"REG_SZ\");" ascii //weight: 5
        $x_3_4 = "shell.RegWrite(\"HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\\" + regname," ascii //weight: 3
        $x_2_5 = "var regname = \"Update Drivers NVIDEO_\" + suffix" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Lazy_A_2147983307_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Lazy.A!MTB"
        threat_id = "2147983307"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {45 0f b6 c0 45 0f b6 ca 45 0f 43 c8 44 6b c2 ?? 41 0f b6 d1 44 31 c2 48 ff c0 eb}  //weight: 30, accuracy: Low
        $x_20_2 = {49 01 f4 41 0f b7 04 6c 49 01 f6 41 8b 1c 86 48 01 f3 eb}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

