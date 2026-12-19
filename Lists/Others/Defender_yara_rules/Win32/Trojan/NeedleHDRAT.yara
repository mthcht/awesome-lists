rule Trojan_Win32_NeedleHDRAT_2147984784_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/NeedleHDRAT!atmn"
        threat_id = "2147984784"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "NeedleHDRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "NDLCFG01https://node.elloryai.com" ascii //weight: 3
        $x_2_2 = "Local\\NdlAlive_%.8s" ascii //weight: 2
        $x_2_3 = "\\Microsoft\\DeviceSync\\report\\state.json" ascii //weight: 2
        $x_2_4 = "abe decrypt hr=0x%08lx err=%lu" ascii //weight: 2
        $x_1_5 = "{\"type\":\"clipboard\",\"text\":\"%s\"}" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

