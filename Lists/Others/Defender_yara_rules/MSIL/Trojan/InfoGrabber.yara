rule Trojan_MSIL_InfoGrabber_AMTB_2147983332_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/InfoGrabber!AMTB"
        threat_id = "2147983332"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "InfoGrabber"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "GrabRobloxCookies" ascii //weight: 1
        $x_2_2 = "G8l Grabber" ascii //weight: 2
        $x_1_3 = "InfoGrabber" ascii //weight: 1
        $x_2_4 = "C:\\TEMP\\g8l.log" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

