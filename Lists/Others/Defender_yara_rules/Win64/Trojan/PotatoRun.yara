rule Trojan_Win64_PotatoRun_JH_2147984260_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/PotatoRun.JH"
        threat_id = "2147984260"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "PotatoRun"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "hint:    getST -spn cifs/" wide //weight: 1
        $x_1_2 = "hint:    rx.py --impacket-rbcd -d DOMAIN --user " wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

