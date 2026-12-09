rule Trojan_MSIL_SheetRat_BA_2147983856_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/SheetRat.BA!MTB"
        threat_id = "2147983856"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "SheetRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {06 20 0d 66 19 00 5a 20 5f f3 6e 3c 58 07 61 0a 07 17 58 0b 07 1e 32 e8}  //weight: 2, accuracy: High
        $x_2_2 = {07 08 02 08 91 06 08 06 8e 69 5d 91 61 d1 9d 08 17 58 0c 08 02 8e 69 32 e7}  //weight: 2, accuracy: High
        $x_1_3 = "Invoke" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

