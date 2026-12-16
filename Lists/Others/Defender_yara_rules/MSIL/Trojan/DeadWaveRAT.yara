rule Trojan_MSIL_DeadWaveRAT_AMTB_2147984325_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/DeadWaveRAT!AMTB"
        threat_id = "2147984325"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "DeadWaveRAT"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "ShowFakeUpdate" ascii //weight: 1
        $x_1_2 = "DeadWave Rat was here" ascii //weight: 1
        $x_1_3 = "NotepadSpam" ascii //weight: 1
        $x_1_4 = "DeadWave Chat" ascii //weight: 1
        $x_1_5 = "HACKER_TERM" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

