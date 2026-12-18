rule Worm_Win64_IISNemesTask_A_2147984681_0
{
    meta:
        author = "defender2yara"
        detection_name = "Worm:Win64/IISNemesTask.A"
        threat_id = "2147984681"
        type = "Worm"
        platform = "Win64: Windows 64-bit platform"
        family = "IISNemesTask"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "schtasks.exe /create" wide //weight: 1
        $x_1_2 = "WinDefendUpdate" wide //weight: 1
        $x_1_3 = "Windows\\Temp\\heal.bat" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

