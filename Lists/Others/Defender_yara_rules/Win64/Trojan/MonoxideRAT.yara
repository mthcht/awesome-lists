rule Trojan_Win64_MonoxideRAT_K_2147984215_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/MonoxideRAT.K!MTB"
        threat_id = "2147984215"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "MonoxideRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "https://monoxide.vip" ascii //weight: 1
        $x_1_2 = "MonoxideChat" ascii //weight: 1
        $x_1_3 = "MonoxideHidden" ascii //weight: 1
        $x_1_4 = "MonoxideWd800838d56f46c5740afb" ascii //weight: 1
        $x_1_5 = "MonoxideClient/1.0" ascii //weight: 1
        $x_1_6 = "upload.bin" ascii //weight: 1
        $x_1_7 = "persist:task-ok" ascii //weight: 1
        $x_1_8 = "monoxide_wall.bmp" ascii //weight: 1
        $x_1_9 = "lnksave" ascii //weight: 1
        $x_1_10 = "/goodbye" ascii //weight: 1
        $x_1_11 = "/browsers" ascii //weight: 1
        $x_1_12 = "[failed to start shell]" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

