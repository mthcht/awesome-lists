rule Trojan_Win64_DBadur_AMAA_2147920894_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DBadur.AMAA!MTB"
        threat_id = "2147920894"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DBadur"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {80 c1 03 48 63 c2 42 30 4c 08 0a 41 ff 01 eb ?? 8d 41 05 44 3b c0 75 ?? 80 c1 04 48 63 c2 42 30 4c 08 0a 41 ff 01 eb 95 48 63 ca 8d 42 ?? 42 30 44 09 0a ff c2 83 fa 0e 72}  //weight: 3, accuracy: Low
        $x_2_2 = "https://05412.net/zmm" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DBadur_GTZ_2147926092_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DBadur.GTZ!MTB"
        threat_id = "2147926092"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DBadur"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {34 c8 0a 27 54 5b d2 21 54}  //weight: 5, accuracy: High
        $x_5_2 = {2c 57 d0 87 ?? ?? ?? ?? d0 2f 95 10 32 ?? ?? 67 95 10 32}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DBadur_SXD_2147952150_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DBadur.SXD!MTB"
        threat_id = "2147952150"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DBadur"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {2e 63 6f 63 6b ?? ?? ?? 58 ca 99 00 00 ?? 54 00}  //weight: 2, accuracy: Low
        $x_2_2 = {0b 02 0e 2b 00 ?? 3f 00 00 3a b4}  //weight: 2, accuracy: Low
        $x_3_3 = {49 44 41 54 78 da ec 7d 05 7c a4 69 9d 74 77 66 e2 9e 74 3a 69 77}  //weight: 3, accuracy: High
        $x_3_4 = {c5 9b de f4 26 79 7f 6c 6c 4c 31 34 34 a4}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DBadur_GMF_2147971873_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DBadur.GMF!MTB"
        threat_id = "2147971873"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DBadur"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {80 c1 0b 32 c8 88 4d 00 80 fa 5c}  //weight: 10, accuracy: High
        $x_1_2 = "netblokirovka.asia" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DBadur_AQ_2147981346_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DBadur.AQ!MTB"
        threat_id = "2147981346"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DBadur"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 8b c8 4d 8d 40 08 48 c1 e1 ?? 48 33 c8 48 8b d1 48 c1 ea ?? 48 33 d1 48 8b c2 48 c1 e0 ?? 48 33 c2 49 31 40 f8 49 83 e9 01 75}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DBadur_AS_2147982838_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DBadur.AS!MTB"
        threat_id = "2147982838"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DBadur"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "26"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 8d 15 9c 9e 4d 00 48 89 94 24 ?? ?? ?? ?? 48 c7 84 24 ?? ?? ?? ?? ?? ?? ?? ?? 48 8d 94 24 ?? ?? ?? ?? 48 89 94 24 ?? ?? ?? ?? 48 c7 84 24 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 84 24}  //weight: 10, accuracy: Low
        $x_5_2 = {66 89 0c b8 49 83 f8 ?? 0f 97 c1 66 89 74 b8 ?? 41 08 cc 31 ff 41 80 fc}  //weight: 5, accuracy: Low
        $x_3_3 = {49 89 74 03 ?? 4d 89 7c 03 ?? 4d 89 44 03 ?? 49 89 6c 03 ?? 4d 89 74 03 ?? 4d 89 6c 03 ?? 48 8b 4c 24 ?? 49 89 4c 03 ?? 49 89 5c 03 ?? 48 8b 4c 24}  //weight: 3, accuracy: Low
        $x_6_4 = "md.exe /e:ON /v:OFF /d /c " ascii //weight: 6
        $x_2_5 = "h2::hpack::decodermessagelenremaining" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DBadur_A_2147984628_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DBadur.A!MTB"
        threat_id = "2147984628"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DBadur"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {0f b6 04 01 0f b6 4c 24 34 0f b6 c9 33 c1 48 63 4c 24 58 88 84 0c 00 01 00 00 eb}  //weight: 30, accuracy: High
        $x_20_2 = {8b 4c 24 48 48 69 c9 ?? ?? 00 00 48 8b 94 24 90 00 00 00 8b 4c 0a 04 48 03 c1 8b 4c 24 48 48 69 c9}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

