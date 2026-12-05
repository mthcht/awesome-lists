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

