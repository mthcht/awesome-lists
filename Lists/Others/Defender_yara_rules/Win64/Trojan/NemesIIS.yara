rule Trojan_Win64_NemesIIS_A_2147985135_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/NemesIIS.A!AMTB"
        threat_id = "2147985135"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "NemesIIS"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}" ascii //weight: 3
        $x_3_2 = "g{6EDD6D74-C007-4E75-B76A-E5740995E24C}" ascii //weight: 3
        $x_1_3 = "in8ikd(9.*?.kd?%kin8ikd?9kin8ikd8(k$%'$,$%kd9'k#\",#.8?kd-" ascii //weight: 1
        $x_1_4 = "\"%s\" /create /tn \"%s\" /tr \"%s\" /sc onlogon /rl highest /f" ascii //weight: 1
        $x_1_5 = "in8ikd(9.*?.kd?%kin8ikd?9kin8ikd8(k$%8?*9?kd9>k" ascii //weight: 1
        $x_1_6 = "\"%s\" /create /tn \"%s\" /tr \"%s\" /sc onstart /ru SYSTEM /rl highest /f" ascii //weight: 1
        $x_1_7 = "ZV7HqjIjz5" ascii //weight: 1
        $x_1_8 = "G6dm1A2Zn4" ascii //weight: 1
        $x_1_9 = "8rIKFDmhC8" ascii //weight: 1
        $x_1_10 = "XKmS5HaKBw" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 6 of ($x_1_*))) or
            ((2 of ($x_3_*) and 3 of ($x_1_*))) or
            (all of ($x*))
        )
}

