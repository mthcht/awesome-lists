rule Trojan_MSIL_Dizemp_AC_2147985756_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dizemp.AC!MTB"
        threat_id = "2147985756"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dizemp"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {00 08 09 07 09 91 06 09 06 8e 69 5d 91 61 d2 9c 00 09 17 58 0d 09 07 8e 69 fe 04 13 05 11 05 2d df}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

