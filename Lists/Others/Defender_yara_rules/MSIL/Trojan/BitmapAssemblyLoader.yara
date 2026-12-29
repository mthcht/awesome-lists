rule Trojan_MSIL_BitmapAssemblyLoader_A_2147985477_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/BitmapAssemblyLoader.A"
        threat_id = "2147985477"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "BitmapAssemblyLoader"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {7b 1e 00 00 04 17 6f 4f 00 00 0a 00 02 7b 1e 00 00 04 1f 64 6f 50 00 00 0a 00 02 7b 1e 00 00 04 02 fe 06 06 00 00 06 73 51 00 00 0a 6f 52 00 00 0a 00 02 22 00 00 c0 40 22 00 00 50 41 73 53 00 00 0a 28 54 00 00 0a 00}  //weight: 5, accuracy: High
        $x_2_2 = {06 14 7d 47 00 00 04 06 14 7d 49 00 00 04 06 14 7d 4a 00 00 04 06 14 7d 4b 00 00 04 06 14 7d 4c 00 00 04 06 14 7d 44 00 00 04}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

