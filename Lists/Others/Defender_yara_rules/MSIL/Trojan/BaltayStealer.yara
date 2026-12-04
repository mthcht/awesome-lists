rule Trojan_MSIL_BaltayStealer_AMTB_2147983543_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/BaltayStealer!AMTB"
        threat_id = "2147983543"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "BaltayStealer"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Baltay Stealer" ascii //weight: 2
        $x_1_2 = "ReadMaskedCards" ascii //weight: 1
        $x_1_3 = "Baltay_telegram" ascii //weight: 1
        $x_2_4 = "AbePoc.LockedFile" ascii //weight: 2
        $x_1_5 = "SELECT origin_url, username_value, password_value FROM logins" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 3 of ($x_1_*))) or
            ((2 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

