rule Backdoor_MSIL_DiscordRat_AM_2147984650_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:MSIL/DiscordRat.AM!MTB"
        threat_id = "2147984650"
        type = "Backdoor"
        platform = "MSIL: .NET intermediate language scripts"
        family = "DiscordRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {00 44 69 73 63 6f 72 64 5f 72 61 74 00}  //weight: 4, accuracy: High
        $x_4_2 = {00 46 69 6e 64 53 65 73 73 69 6f 6e 43 68 61 6e 6e 65 6c 52 65 6d 6f 74 65 00}  //weight: 4, accuracy: High
        $x_3_3 = {00 77 65 62 63 61 6d 70 69 63 00}  //weight: 3, accuracy: High
        $x_1_4 = {00 43 72 65 61 74 65 48 6f 73 74 69 6e 67 43 68 61 6e 6e 65 6c 00}  //weight: 1, accuracy: High
        $x_1_5 = {00 73 65 6e 64 70 61 73 73 77 6f 72 64 00}  //weight: 1, accuracy: High
        $x_1_6 = {00 67 65 74 5f 74 6f 6b 65 6e 73 00}  //weight: 1, accuracy: High
        $x_1_7 = {00 42 79 74 65 73 54 6f 57 61 6c 6c 70 61 70 65 72 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_1_*))) or
            (all of ($x*))
        )
}

