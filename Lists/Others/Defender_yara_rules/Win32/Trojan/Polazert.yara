rule Trojan_Win32_Polazert_2147984553_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Polazert!atmn"
        threat_id = "2147984553"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Polazert"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "19"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "NDLCFG01" ascii //weight: 3
        $x_3_2 = "abe clsid=%s browser=%s src=%s off=%d" ascii //weight: 3
        $x_3_3 = "NDL_ABE_NO_DIRECT" ascii //weight: 3
        $x_2_4 = "abe offline key32 ok lvl=%u" ascii //weight: 2
        $x_2_5 = "Local\\ndlcap_%lu" ascii //weight: 2
        $x_2_6 = "\\Microsoft\\DeviceSync\\report\\state.json" ascii //weight: 2
        $x_2_7 = "persist sched xml ok len=%d" ascii //weight: 2
        $x_2_8 = "stealth on" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

