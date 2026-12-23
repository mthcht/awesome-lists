rule Trojan_MSIL_NJRAT_LV_2147983572_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRAT.LV!MTB"
        threat_id = "2147983572"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "NJRAT LHWBE VERSION" ascii //weight: 5
        $x_5_2 = "NJRAT YUBUKI VERSION" ascii //weight: 5
        $x_5_3 = "NJRAT SOVIET VERSION" ascii //weight: 5
        $x_5_4 = "\\mason_users\\" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (2 of ($x*))
}

rule Trojan_MSIL_NJRAT_NV_2147983573_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRAT.NV!MTB"
        threat_id = "2147983573"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "Rat.Builder.resources" ascii //weight: 5
        $x_2_2 = "\\njfm_" ascii //weight: 2
        $x_1_3 = "Keylog.rtf" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRAT_NV_2147983573_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRAT.NV!MTB"
        threat_id = "2147983573"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0d 06 16 6a 6f ?? 00 00 0a 09 17 da 17 d6 17 da 17 d6 8d ?? 00 00 01 13 04 07 11 04 16 09 6f ?? 00 00 0a 26 07 6f ?? 00 00 0a 06 6f ?? 00 00 0a 11 04 2a}  //weight: 10, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRAT_MV_2147984496_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRAT.MV!MTB"
        threat_id = "2147984496"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "NJRAT.NJRAT" ascii //weight: 5
        $x_2_2 = "KeyloggerToolStripMenuItem" ascii //weight: 2
        $x_5_3 = "njRAT v0." ascii //weight: 5
        $x_2_4 = "clsListviewSorter" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

