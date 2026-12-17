rule Ransom_MSIL_Sorry_AS_2147984461_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:MSIL/Sorry.AS!MTB"
        threat_id = "2147984461"
        type = "Ransom"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Sorry"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {02 0e 06 16 1f 10 0e 07 16 6f ?? 00 00 0a 26 0e 06 ?? 1d 00 00 06 1f 10 0e 04 06 59 28 ?? 00 00 0a 0b 16 0c 2b 15 0e 05 06 08 58 05 06 08 58 91 0e 07 08 91 61 d2 9c 08 17 58 0c 08 07}  //weight: 10, accuracy: Low
        $x_1_2 = "All encryption groups completed" ascii //weight: 1
        $x_1_3 = "Global\\WinSingle" ascii //weight: 1
        $x_1_4 = ".sorry" ascii //weight: 1
        $x_1_5 = "README.md" ascii //weight: 1
        $x_1_6 = "stop MSSQLSERVER" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

