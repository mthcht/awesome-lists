rule Trojan_MSIL_CleanStealer_AMTB_2147984047_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/CleanStealer!AMTB"
        threat_id = "2147984047"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "CleanStealer"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "CleanStealer.pdb" ascii //weight: 2
        $x_2_2 = "CleanStealer" ascii //weight: 2
        $x_1_3 = "CleanStealer.Properties.Resources.resources" ascii //weight: 1
        $x_1_4 = "CloneFileByHandleHijacking" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

