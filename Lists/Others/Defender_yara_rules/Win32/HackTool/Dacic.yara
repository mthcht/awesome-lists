rule HackTool_Win32_Dacic_2147985346_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win32/Dacic!atmn"
        threat_id = "2147985346"
        type = "HackTool"
        platform = "Win32: Windows 32-bit platform"
        family = "Dacic"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "http://haha.ifhmodule.com/PointB/Samarinda/dll.php" ascii //weight: 3
        $x_3_2 = "Start PointBlank now..." ascii //weight: 3
        $x_3_3 = "DLL path writen successfully." ascii //weight: 3
        $x_3_4 = "Cannot Copy File,Harap Buka Ulang Tools Injection Atau Hubungi Seller" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

