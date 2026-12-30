rule HackTool_Win64_Cerbu_2147985596_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/Cerbu!atmn"
        threat_id = "2147985596"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "GBTGAME v3 Launcher" wide //weight: 3
        $x_3_2 = "gbt-vbs.txn" wide //weight: 3
        $x_3_3 = "RTCore64 payload unavailable" wide //weight: 3
        $x_3_4 = "DSE bypass successful" wide //weight: 3
        $x_1_5 = "System32\\drivers\\RTCore64.sys" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 1 of ($x_1_*))) or
            ((4 of ($x_3_*))) or
            (all of ($x*))
        )
}

