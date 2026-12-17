rule Trojan_Win64_Tinukebot_GA_2147924837_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tinukebot.GA!MTB"
        threat_id = "2147924837"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tinukebot"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "string too long" ascii //weight: 1
        $x_3_2 = "176.111.174.140" ascii //weight: 3
        $x_1_3 = "/api.php" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tinukebot_AMDG_2147932736_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tinukebot.AMDG!MTB"
        threat_id = "2147932736"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tinukebot"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "http://176.113.115.149" wide //weight: 10
        $x_10_2 = "http://185.81.68.156" wide //weight: 10
        $x_1_3 = "url_blacklist" ascii //weight: 1
        $x_1_4 = "AVGBrowser.exe" ascii //weight: 1
        $x_1_5 = "injects" ascii //weight: 1
        $x_1_6 = "Credit Card Number" ascii //weight: 1
        $x_1_7 = "ReflectiveLoader" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 5 of ($x_1_*))) or
            ((2 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tinukebot_LR_2147966549_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tinukebot.LR!MTB"
        threat_id = "2147966549"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tinukebot"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {33 d2 48 8d 7f 01 44 8b c8 8b c3 ff c3 41 f7 f1 0f b6 04 32 30 47 ff 3b dd}  //weight: 20, accuracy: High
        $x_10_2 = {44 30 01 48 8d 49 01 48 ff ca}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tinukebot_LR_2147966549_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tinukebot.LR!MTB"
        threat_id = "2147966549"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tinukebot"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "no profiles.ini -> fresh profile launch" ascii //weight: 1
        $x_2_2 = "chromium: session launch handed over to the victim's browser (attempt %d) - freeing the profile again" ascii //weight: 2
        $x_3_3 = "Componenti di sistema importanti potrebbero essere cancellati." ascii //weight: 3
        $x_4_4 = "Installazione dei pacchetti di aggiornamento di Windows" ascii //weight: 4
        $x_5_5 = "Belangrijke systeemonderdelen kunnen worden gewist." ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

