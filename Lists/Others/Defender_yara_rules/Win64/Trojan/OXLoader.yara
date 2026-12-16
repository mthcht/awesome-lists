rule Trojan_Win64_OXLoader_AAB_2147984364_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/OXLoader.AAB!AMTB"
        threat_id = "2147984364"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "OXLoader"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "\\buildslave\\unity\\build\\artifacts\\UnityPlayer\\Win64_nondev_m_r\\UnityPlayer_Win64_mono_x64.pdb" ascii //weight: 10
        $x_1_2 = "cmd /C\"sH1" ascii //weight: 1
        $x_1_3 = "all set H1" ascii //weight: 1
        $x_1_4 = "M=r&&setL" ascii //weight: 1
        $x_1_5 = "7Xg4=RuL" ascii //weight: 1
        $x_1_6 = "nOnce /tH" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

