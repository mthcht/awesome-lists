rule Trojan_MacOS_LawfulRat_DA_2147983741_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MacOS/LawfulRat.DA!MTB"
        threat_id = "2147983741"
        type = "Trojan"
        platform = "MacOS: "
        family = "LawfulRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_MACHOHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "iter..IterMut$LT$Z$GT$$u20$as$u20$zeroize..Zeroize$GT$7zeroize17he6fbcd15a444bd44" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

