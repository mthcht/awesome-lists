rule TrojanDownloader_Win32_MicrosoftHelp_A_2147985570_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win32/MicrosoftHelp.A"
        threat_id = "2147985570"
        type = "TrojanDownloader"
        platform = "Win32: Windows 32-bit platform"
        family = "MicrosoftHelp"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "\\microsofthelp.exe" ascii //weight: 2
        $x_2_2 = "WindowsHookExON" ascii //weight: 2
        $x_2_3 = "HidePlugin.dll" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

