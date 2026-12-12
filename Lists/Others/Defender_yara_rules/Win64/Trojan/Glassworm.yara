rule Trojan_Win64_Glassworm_SD_2147984088_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Glassworm.SD!MTB"
        threat_id = "2147984088"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Glassworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Plugin_GetInfo" ascii //weight: 1
        $x_1_2 = "Plugin_Execute" ascii //weight: 1
        $x_1_3 = "Plugin_Cleanup" ascii //weight: 1
        $x_1_4 = "Plugin_Unload" ascii //weight: 1
        $x_1_5 = "[MEMLOADER] Plugin loaded successfully: %s" ascii //weight: 1
        $x_1_6 = "persistence-state" ascii //weight: 1
        $x_1_7 = "Local\\KKKD.PluginResource" ascii //weight: 1
        $x_1_8 = "telegram-tdata" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

