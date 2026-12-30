rule HackTool_Win64_Killer_2147985588_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/Killer!atmn"
        threat_id = "2147985588"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Killer"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "jvlp.exe" ascii //weight: 3
        $x_3_2 = "C:\\Windows\\Temp\\jvk2.txt" ascii //weight: 3
        $x_1_3 = "kill %s pid=%lu -> %d err=%lu" ascii //weight: 1
        $x_1_4 = "kill %s pid=%lu OpenProcess FAIL err=%lu" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

