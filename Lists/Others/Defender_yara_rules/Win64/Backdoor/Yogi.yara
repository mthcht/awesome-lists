rule Backdoor_Win64_Yogi_2147985597_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/Yogi!atmn"
        threat_id = "2147985597"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "C:\\ProgramData\\WindowsNvCache\\SystemBin\\logs\\rat_" ascii //weight: 3
        $x_3_2 = "\\comandos.dll" ascii //weight: 3
        $x_3_3 = "/upload/terminal" ascii //weight: 3
        $x_1_4 = "/upload?filename=" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

