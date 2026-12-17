rule Trojan_Linux_ClickFix_SA_2147941986_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/ClickFix.SA"
        threat_id = "2147941986"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "ClickFix"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "salorttactical.top/" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_ClickFix_OM_2147984557_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/ClickFix.OM!MTB"
        threat_id = "2147984557"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "ClickFix"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "curl -" wide //weight: 1
        $x_1_2 = "bash -c" wide //weight: 1
        $x_1_3 = "&& exec bash u" wide //weight: 1
        $x_1_4 = ">/dev/null 2>&1" wide //weight: 1
        $x_1_5 = "; setsid" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

