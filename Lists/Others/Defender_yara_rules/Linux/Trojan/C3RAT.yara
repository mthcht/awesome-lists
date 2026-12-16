rule Trojan_Linux_C3RAT_A_2147984435_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/C3RAT.A!AMTB"
        threat_id = "2147984435"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "C3RAT"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "26"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "main.credHarvest" ascii //weight: 3
        $x_3_2 = "main.c2TCP" ascii //weight: 3
        $x_3_3 = "main.hideComm" ascii //weight: 3
        $x_3_4 = "main.persistBoot" ascii //weight: 3
        $x_3_5 = "main.persistLinux" ascii //weight: 3
        $x_3_6 = "main.persistClear" ascii //weight: 3
        $x_3_7 = "main.lateral" ascii //weight: 3
        $x_2_8 = "main.shareEnum" ascii //weight: 2
        $x_2_9 = "main.intranetMap" ascii //weight: 2
        $x_1_10 = "main.c2base" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

