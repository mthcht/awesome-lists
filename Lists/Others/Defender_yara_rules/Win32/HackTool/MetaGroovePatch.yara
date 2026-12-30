rule HackTool_Win32_MetaGroovePatch_A_2147985569_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win32/MetaGroovePatch.A"
        threat_id = "2147985569"
        type = "HackTool"
        platform = "Win32: Windows 32-bit platform"
        family = "MetaGroovePatch"
        severity = "High"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "METAGROOVE.P" ascii //weight: 3
        $x_4_2 = "Incorrect version of METAGROOVE.P !" ascii //weight: 4
        $x_4_3 = "MetaGroove V 1.03 Lightwave Modeler Plugin Crack. By Kiyone!" ascii //weight: 4
        $x_5_4 = {c6 06 8b ba e4 1c 00 00}  //weight: 5, accuracy: High
        $x_5_5 = {c6 06 c1 ba e5 1c 00 00}  //weight: 5, accuracy: High
        $x_5_6 = {c6 06 eb ba ea 1c 00 00}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((2 of ($x_5_*))) or
            (all of ($x*))
        )
}

