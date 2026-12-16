rule Trojan_Win32_IISMachineKeyDiscovery_A_2147984437_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/IISMachineKeyDiscovery.A!cmd"
        threat_id = "2147984437"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "IISMachineKeyDiscovery"
        severity = "Critical"
        info = "cmd: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "\\microsoft\\asp.net\\" wide //weight: 1
        $x_1_2 = "\\autogenkeys" wide //weight: 1
        $x_1_3 = "query" wide //weight: 1
        $x_1_4 = "get-childitem" wide //weight: 1
        $x_1_5 = "get-itemproperty" wide //weight: 1
        $x_1_6 = "get-itempropertyvalue" wide //weight: 1
        $x_1_7 = "gci" wide //weight: 1
        $x_1_8 = "gp" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

