rule TrojanDownloader_Win32_Express_2147985065_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win32/Express!atmn"
        threat_id = "2147985065"
        type = "TrojanDownloader"
        platform = "Win32: Windows 32-bit platform"
        family = "Express"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Global\\ftp_fetch_run_single_instance_mutex" wide //weight: 3
        $x_3_2 = "http://site.hfgjjkrewjk.com/url.txt" wide //weight: 3
        $x_3_3 = "MicrosoftEdgeUpdateTaskMachineCore" wide //weight: 3
        $x_1_4 = "FTPFetchRun/1.0" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 1 of ($x_1_*))) or
            ((3 of ($x_3_*))) or
            (all of ($x*))
        )
}

