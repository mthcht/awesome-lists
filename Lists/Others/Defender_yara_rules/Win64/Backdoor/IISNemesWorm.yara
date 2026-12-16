rule Backdoor_Win64_IISNemesWorm_A_2147984378_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/IISNemesWorm.A"
        threat_id = "2147984378"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "IISNemesWorm"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {0f 57 c0 0f 11 45 ?? 0f 57 c9 f3 0f 7f 4d ?? 48 8b 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? 4c 8b c0 48 8b 15 ?? ?? ?? ?? 48 8d 4d ?? e8 ?? ?? ?? ?? 90}  //weight: 6, accuracy: Low
        $x_6_2 = {0f 57 c0 0f 11 45 ?? 0f 57 c9 f3 0f 7f 4d ?? 48 8b 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? 4c 8b c0 48 8b 15 ?? ?? ?? ?? 48 8d 4d ?? e8 ?? ?? ?? ?? 90 4c 8d 45 ?? 48 8d 95 ?? ?? ?? ?? 48 8b 4c 24 ?? e8 ?? ?? ?? ?? 90 4c 8b 45}  //weight: 6, accuracy: Low
        $x_4_3 = "Dim r=HttpContext.Current.Response" ascii //weight: 4
        $x_4_4 = "';try{(New-Object Net.WebClient).DownloadFile('" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_6_*) and 1 of ($x_4_*))) or
            (all of ($x*))
        )
}

rule Backdoor_Win64_IISNemesWorm_B_2147984379_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/IISNemesWorm.B"
        threat_id = "2147984379"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "IISNemesWorm"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {88 47 28 48 8d 4f 29 ?? 8b c6 49 8b d4 e8 29 00 0f 10 05 ?? ?? ?? ?? 0f 11 07 0f 10 0d ?? ?? ?? ?? 0f 11 4f 10 f2 0f 10 05 ?? ?? ?? ?? f2 0f 11 47 20 0f b6 05 ?? ?? ?? ?? 88 47 28 48 8d 4f 29 ?? 8b c6 49 8b d4 e8}  //weight: 8, accuracy: Low
        $x_8_2 = {41 b8 40 1f 00 00 48 8d [0-3] 48 8d 4c 24 ?? e8 ?? ?? ?? ?? 90}  //weight: 8, accuracy: Low
        $x_2_3 = "NEMESIIS-RCE:" ascii //weight: 2
        $x_2_4 = "NemesIIS Autohunt" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_8_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

