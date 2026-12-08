rule Ransom_MSIL_Dark_AMTB_2147983647_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:MSIL/Dark!AMTB"
        threat_id = "2147983647"
        type = "Ransom"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dark"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "NUKE START" ascii //weight: 1
        $x_1_2 = ".dark" ascii //weight: 1
        $x_1_3 = "SYSTEM LOCKED BY DARK" ascii //weight: 1
        $x_1_4 = "READ_ME.txt" ascii //weight: 1
        $x_1_5 = "rats hunted" ascii //weight: 1
        $x_1_6 = "dark_crash.txt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

