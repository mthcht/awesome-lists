rule Trojan_MSIL_NmsLoader_A_2147984695_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NmsLoader.A"
        threat_id = "2147984695"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NmsLoader"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4e 6d 73 4c 6f 61 64 65 72 00}  //weight: 1, accuracy: High
        $x_1_2 = {50 61 74 63 68 41 6d 73 69 00}  //weight: 1, accuracy: High
        $x_1_3 = "amsi.dll" wide //weight: 1
        $x_1_4 = "AmsiScanBuffer" wide //weight: 1
        $x_1_5 = {13 06 11 06 16 20 b8 00 00 00 9c 11 06 17 1f 57 9c 11 06 18 16 9c 11 06 19 1d 9c 11 06 1a 20 80 00 00 00 9c 11 06 1b 20 c3 00 00 00 9c 11 06 16 08 1c}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

