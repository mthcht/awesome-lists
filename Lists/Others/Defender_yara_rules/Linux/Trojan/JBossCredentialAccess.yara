rule Trojan_Linux_JBossCredentialAccess_A_2147984560_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/JBossCredentialAccess.A!MTB"
        threat_id = "2147984560"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "JBossCredentialAccess"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "curl" wide //weight: 1
        $x_1_2 = "--data-urlencode" wide //weight: 1
        $x_1_3 = ".jsp" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

