rule Trojan_MSIL_GodPotatoLoader_A_2147984696_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/GodPotatoLoader.A"
        threat_id = "2147984696"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "GodPotatoLoader"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {67 6f 64 70 6f 74 61 74 6f 5f 6c 6f 61 64 65 72 00}  //weight: 1, accuracy: High
        $x_1_2 = {4e 6d 73 4c 6f 61 64 65 72 00}  //weight: 1, accuracy: High
        $x_1_3 = "nms_gp_enc" wide //weight: 1
        $x_1_4 = "nmsgp_used" wide //weight: 1
        $x_1_5 = {47 65 74 4d 61 6e 69 66 65 73 74 52 65 73 6f 75 72 63 65 53 74 72 65 61 6d 00}  //weight: 1, accuracy: High
        $x_1_6 = {09 11 04 6f ?? ?? ?? ?? 13 05 73 ?? ?? ?? ?? 13 06 11 05 11 06 6f ?? ?? ?? ?? 11 06 6f ?? ?? ?? ?? 13 07}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

