rule Trojan_Win32_DarkCoreRAT_2147985326_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/DarkCoreRAT!atmn"
        threat_id = "2147985326"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "DarkCoreRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "config sentinel=0x%02X host='%.64s' port=%u cdn=%d cdn_host='%.64s' cdn_port=%u tor=%d install=%d ad=%d vm=%d sb=%d" ascii //weight: 3
        $x_2_2 = "DoSession(CDN): serverPub received, deriving session keys..." ascii //weight: 2
        $x_3_3 = "MODULE_SHUTDOWN soft-stop HVNC via PKT 0x91" ascii //weight: 3
        $x_2_4 = "[CP5-D] step D: checking anti_debug/vm/sandbox/cis" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

