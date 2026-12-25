rule Trojan_Win32_Adware360SafeBrowse_2147985325_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Adware360SafeBrowse!atmn"
        threat_id = "2147985325"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Adware360SafeBrowse"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "SELECT StrSoft FROM upzxtxt WHERE StrPc = '" wide //weight: 3
        $x_3_2 = "reg delete HKLM\\SYSTEM\\ControlSet001\\Services\\xtLoader\\  /f" wide //weight: 3
        $x_3_3 = "reg delete HKEY_LOCAL_MACHINE\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run /v xtLoader /f" wide //weight: 3
        $x_2_4 = "f = fso.DeleteFolder(\"C:\\Program Files\\xt\")" ascii //weight: 2
        $x_2_5 = "--conditional-get --allow-overwrite --max-tries=0 --retry-wait=1 --on-download-complete=\"" wide //weight: 2
        $x_2_6 = "\\360zip_yqlm_243988.exe /S /pid=yqlm" wide //weight: 2
        $x_1_7 = "DRIVER={MySQL ODBC 3.51 Driver};" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 2 of ($x_2_*) and 1 of ($x_1_*))) or
            ((3 of ($x_3_*) and 3 of ($x_2_*))) or
            (all of ($x*))
        )
}

