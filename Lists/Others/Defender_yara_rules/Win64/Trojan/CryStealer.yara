rule Trojan_Win64_CryStealer_MK_2147983929_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CryStealer.MK!MTB"
        threat_id = "2147983929"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CryStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "CRY STEALER screenshot" wide //weight: 10
        $x_5_2 = "CRY STEALER data logs" wide //weight: 5
        $x_3_3 = "SELECT url, title, visit_count FROM urls ORDER BY last_visit_time DESC LIMIT 300" wide //weight: 3
        $x_2_4 = "{\"username\":\"CRY STEALER\",\"content\":\"" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

