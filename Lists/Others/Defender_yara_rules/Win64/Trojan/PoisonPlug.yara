rule Trojan_Win64_PoisonPlug_AC_2147984078_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/PoisonPlug.AC!MTB"
        threat_id = "2147984078"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "PoisonPlug"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "ma_lockdown_service.dll" ascii //weight: 1
        $x_1_2 = "McAfee Agent" ascii //weight: 1
        $x_1_3 = "MA lockdown Service" ascii //weight: 1
        $x_1_4 = "acbde.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

