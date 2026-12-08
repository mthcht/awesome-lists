rule Backdoor_Win32_GraphWorm_PA_2147983684_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win32/GraphWorm.PA!MTB"
        threat_id = "2147983684"
        type = "Backdoor"
        platform = "Win32: Windows 32-bit platform"
        family = "GraphWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "\\C2OverOneDrive_v0316.pdb" ascii //weight: 6
        $x_1_2 = "\\C2OverOneDrive_v0316\\AutoStart.cpp" ascii //weight: 1
        $x_1_3 = {4a b7 23 d9 1f e5 2c 8b}  //weight: 1, accuracy: High
        $x_1_4 = {8a 4b 2c d3 f1 e5 7a 9b 3d 6f 1c 8e 5b 2a d7 4f}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

