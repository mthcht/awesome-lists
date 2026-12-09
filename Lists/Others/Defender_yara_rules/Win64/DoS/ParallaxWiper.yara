rule DoS_Win64_ParallaxWiper_A_2147983819_0
{
    meta:
        author = "defender2yara"
        detection_name = "DoS:Win64/ParallaxWiper.A!dha"
        threat_id = "2147983819"
        type = "DoS"
        platform = "Win64: Windows 64-bit platform"
        family = "ParallaxWiper"
        severity = "Critical"
        info = "dha: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Relax. All your data has already been deleted" ascii //weight: 1
        $x_1_2 = "You'd better watch how Bill dance" ascii //weight: 1
        $x_1_3 = "It's time for Dancing Bill" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

