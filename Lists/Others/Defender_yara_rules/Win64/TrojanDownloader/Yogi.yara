rule TrojanDownloader_Win64_Yogi_ARA_2147978983_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Yogi.ARA!MTB"
        threat_id = "2147978983"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "WinHCheck.exe" ascii //weight: 2
        $x_2_2 = "powershell.exe -ExecutionPolicy Bypass -File" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Yogi_MK_2147983391_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Yogi.MK!MTB"
        threat_id = "2147983391"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_35_1 = {48 8d 1c 17 48 83 c3 08 4a 8d 0c 33 48 89 05 ?? ?? ?? ?? 48 8d 74 24 50 48 89 0e 4c 8d 7c 24 48 41 83 27 00 48 8d 7c 24 40 48 c7 07 08 00 00 00 48 8b 05 ?? ?? ?? ?? 48 83 c0 60 4c 89 7c 24 20 48 c7 c1 ff ff ff ff 48 89 f2 49 89 f8 41 b9 04 00 00 00 ff d0 48 8d 05 ?? ?? ?? ?? 4a 89 04 33}  //weight: 35, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Yogi_C_2147985030_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Yogi.C!MTB"
        threat_id = "2147985030"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "check_admin" ascii //weight: 1
        $x_1_2 = "add_defender_exclusion" ascii //weight: 1
        $x_1_3 = "add_defender_exclusion_programdata" ascii //weight: 1
        $x_1_4 = "current Defender exclusion list" ascii //weight: 1
        $x_1_5 = "adding Defender exclusions" ascii //weight: 1
        $x_1_6 = "wait_after_elevation" ascii //weight: 1
        $x_1_7 = "launch_file" ascii //weight: 1
        $x_1_8 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
        $x_1_9 = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -Command" ascii //weight: 1
        $x_1_10 = "(Get-MpPreference).ExclusionPath;" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (8 of ($x*))
}

rule TrojanDownloader_Win64_Yogi_KK_2147985253_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Yogi.KK!MTB"
        threat_id = "2147985253"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {4c 39 da 74 ?? 48 81 f9 00 10 00 00 73 ?? 42 0f b6 34 18 66 41 89 34 48 48 ff c1 49 89 09 49 ff c3 eb}  //weight: 20, accuracy: Low
        $x_10_2 = "209.99.186.174" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*))) or
            (all of ($x*))
        )
}

