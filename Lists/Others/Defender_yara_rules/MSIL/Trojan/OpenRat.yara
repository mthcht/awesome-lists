rule Trojan_MSIL_OpenRat_AMTB_2147983335_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/OpenRat!AMTB"
        threat_id = "2147983335"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "OpenRat"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "OpenRatCam" ascii //weight: 2
        $x_2_2 = "Local\\OpenRatInst" ascii //weight: 2
        $x_1_3 = "skynetdabest.linkpc.net" ascii //weight: 1
        $x_1_4 = "OpenRatDisp" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

