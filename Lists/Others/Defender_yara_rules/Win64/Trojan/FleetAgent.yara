rule Trojan_Win64_FleetAgent_A_2147985494_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/FleetAgent.A!AMTB"
        threat_id = "2147985494"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "FleetAgent"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "22"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "fleetagentv8" ascii //weight: 3
        $x_3_2 = "FLEET_NODELAY" ascii //weight: 3
        $x_3_3 = "Global\\pdbehhhxzp" ascii //weight: 3
        $x_3_4 = "ths75esvc.exe" ascii //weight: 3
        $x_3_5 = "WinUpdateE7RH" ascii //weight: 3
        $x_3_6 = "WinComponentJVHZF" ascii //weight: 3
        $x_2_7 = "persisted at" ascii //weight: 2
        $x_1_8 = "clicked %d,%d" ascii //weight: 1
        $x_1_9 = "moved to %d,%d" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

