rule Trojan_Linux_MiraiFlylegit_AMTB_2147983454_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/MiraiFlylegit!AMTB"
        threat_id = "2147983454"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "MiraiFlylegit"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "t.me/flylegit" ascii //weight: 2
        $x_2_2 = "176.65.139.166" ascii //weight: 2
        $x_2_3 = "/tmp/iran.%s" ascii //weight: 2
        $x_2_4 = "Looks like you are a honeypot, this tool was made by t.me/flylegit" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

