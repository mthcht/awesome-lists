rule Trojan_Win64_Fragtor_A_2147907877_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Fragtor.A!MTB"
        threat_id = "2147907877"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Fragtor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {50 ac fe c8 f6 d8 2c ?? c0 c8 ?? 34 ?? fe c8 88 45}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Fragtor_MR_2147947781_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Fragtor.MR!MTB"
        threat_id = "2147947781"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Fragtor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 8b 45 f0 48 8d 50 01 48 89 55 f0 0f b6 10 48 8b 45 f8 48 8d 48 01 48 89 4d f8 88 10 48 83 6d 20 01 48 83 7d 20}  //weight: 10, accuracy: High
        $x_5_2 = {89 45 fc 48 8b 45 10 48 8d 50 01 48 89 55 10 0f b6 00 0f b6 c0 89 45 f8 83 7d f8 00 0f 95 c0 84 c0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Fragtor_GVB_2147949111_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Fragtor.GVB!MTB"
        threat_id = "2147949111"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Fragtor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {03 c7 a3 fc 0c 09 10 8b 44 24 38 8d 04 50 03 d0 8a 81 34 48 00 00 04 10 30 02 ff 01 47 8b 01 8b 54 24 1c 0f b7 44 45 10 3b f8 0f 8e ab fe ff ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Fragtor_GVF_2147957687_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Fragtor.GVF!MTB"
        threat_id = "2147957687"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Fragtor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" wide //weight: 2
        $x_1_2 = "Downloaded to Startup: %s" wide //weight: 1
        $x_1_3 = "Self copy failed (admin?)" wide //weight: 1
        $x_1_4 = "www.modedapk.net" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Fragtor_SXF_2147966010_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Fragtor.SXF!MTB"
        threat_id = "2147966010"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Fragtor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {f8 ff ff e2 00 07 00 c7 85 ?? f8 ff ff 94 00 9f 00 c7 85 ?? f8 ff ff 9c 00 7f 00 c7 85 ?? f8 ff ff 89 00 33 00 c7 85 ?? f8 ff ff 60 00 ab 00}  //weight: 30, accuracy: Low
        $x_20_2 = {8b ce 69 c6 95 ff 00 00 83 e1 03 ba b0 f3 d9 45 c1 e1 03 d3 ea 33 d0 0f b6 c2 66 33 84 ?? a4 f8 ff ff 8b 95 ?? ?? ff ff 0f b7 c8}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Fragtor_SXG_2147967545_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Fragtor.SXG!MTB"
        threat_id = "2147967545"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Fragtor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {c7 85 20 f5 ff ff c1 7a 00 00 c7 85 24 f5 ff ff ba 03 00 00 c7 85 28 f5 ff ff 06 3a 00 00 c7 85 2c f5 ff ff d3 cd 00 00}  //weight: 30, accuracy: High
        $x_20_2 = {33 d0 0f b7 8d fc f9 ff ff 03 d1 66 89 95 1c fd ff ff 0f b7 95 1c fd ff ff d1 fa 0f b7 85 48 ff ff ff d1 e0 0b d0 66 89 95 00 ff ff ff 0f b7 8d 1c fd ff ff 6b d1 06 81 e2 ff ff 00 00}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Fragtor_AHA_2147969271_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Fragtor.AHA!MTB"
        threat_id = "2147969271"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Fragtor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 89 42 08 48 8b 42 08 48 89 c1 48 c1 e9 ?? 48 31 c8 48 89 42 08 48 8b 42 08 48 89 c1 48 c1 e1 ?? 48 31 c8 48 89 42}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Fragtor_NZA_2147975790_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Fragtor.NZA!MTB"
        threat_id = "2147975790"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Fragtor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "\\\\.\\pipe\\%08lx" ascii //weight: 1
        $x_1_2 = "13ConnectorHTTP" ascii //weight: 1
        $x_1_3 = "N10__cxxabiv120__si_class_type_infoE" ascii //weight: 1
        $x_3_4 = {8b 45 fc c1 e0 05 89 c2 8b 45 fc 01 c2 89 d0 03 45 f8}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Fragtor_BV_2147982909_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Fragtor.BV!MTB"
        threat_id = "2147982909"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Fragtor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "paradoxiaPID:%s" ascii //weight: 5
        $x_4_2 = "DLL_OK:%ld" ascii //weight: 4
        $x_2_3 = "WANIP:%s" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Fragtor_KK_2147983366_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Fragtor.KK!MTB"
        threat_id = "2147983366"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Fragtor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "36"
        strings_accuracy = "High"
    strings:
        $x_8_1 = "SCREENSHOT:%s.bmp:%i" ascii //weight: 8
        $x_7_2 = "Failed to inject the DLL" ascii //weight: 7
        $x_6_3 = "Failed to open the target process" ascii //weight: 6
        $x_5_4 = "paradoxiaPID:%s" ascii //weight: 5
        $x_4_5 = "record paradoxia notify" ascii //weight: 4
        $x_3_6 = "ReflectiveLoader" ascii //weight: 3
        $x_2_7 = "DLL_OK:%ld" ascii //weight: 2
        $x_1_8 = "F_OK,%s,%i,%s\\%s" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

