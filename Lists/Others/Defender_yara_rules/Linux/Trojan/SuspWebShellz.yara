rule Trojan_Linux_SuspWebShellz_AA_2147984559_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/SuspWebShellz.AA!MTB"
        threat_id = "2147984559"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "| base64 -d" wide //weight: 1
        $x_1_2 = ".jsp" wide //weight: 1
        $x_1_3 = "echo" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

