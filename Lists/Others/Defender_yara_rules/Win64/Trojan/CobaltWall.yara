rule Trojan_Win64_CobaltWall_D_2147983047_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CobaltWall.D!AMTB"
        threat_id = "2147983047"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CobaltWall"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "duskwall.cp314-win_amd64.pyd" ascii //weight: 1
        $x_1_2 = "PyInit_duskwall" ascii //weight: 1
        $x_1_3 = "PyInit_cobaltwall" ascii //weight: 1
        $x_1_4 = "PyInit_sonarreach" ascii //weight: 1
        $x_1_5 = "PyInit_titandrift" ascii //weight: 1
        $x_1_6 = "PyInit_moonpitch" ascii //weight: 1
        $x_1_7 = "PyInit_fifthstrait" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

