rule Trojan_Win64_HackBrowser_2147985334_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/HackBrowser!atmn"
        threat_id = "2147985334"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "HackBrowser"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "github.com/moond4rk/hackbrowserdata/GoSteal/cmd/hack-browser-data" ascii //weight: 3
        $x_3_2 = "abe: trying inject into warm HVNC pid=%d (%s)" ascii //weight: 3
        $x_2_3 = "WHBD_HVNC_EDGE" ascii //weight: 2
        $x_2_4 = "-tags=abe_embed,hvnc_embed" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

