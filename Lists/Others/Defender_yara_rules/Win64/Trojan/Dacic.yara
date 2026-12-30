rule Trojan_Win64_Dacic_ADA_2147906287_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.ADA!MTB"
        threat_id = "2147906287"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4c 03 c0 66 90 b8 9d 82 97 53 4d 8d 40 01 f7 e9 c1 fa 04 8b c2 c1 e8 1f 03 d0 0f be c2 6b d0 31 0f b6 c1 ff c1 2a c2 04 30 41 30 40 ff 83 f9 0c}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_ADC_2147906302_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.ADC!MTB"
        threat_id = "2147906302"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4c 03 c0 66 66 0f 1f 84 00 ?? ?? ?? ?? b8 93 24 49 92 4d 8d 40 01 f7 e9 03 d1 c1 fa 05 8b c2 c1 e8 1f 03 d0 0f be c2 6b d0 38 0f b6 c1 ff c1 2a c2 04 36 41 30 40 ff 83 f9 0c}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_ADI_2147906308_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.ADI!MTB"
        threat_id = "2147906308"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4d 63 c8 4d 03 ca 0f 1f 40 00 66 0f 1f 84 00 00 00 00 00 b8 ?? ?? ?? ?? 41 f7 e8 41 03 d0 c1 fa 05 8b c2 c1 e8 1f 03 d0 0f be c2 6b c8 39 41 0f b6 c0 2a c1 04 34 41 30 01 41 ff c0 4d 8d 49 01 41 83 f8 41}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_ADJ_2147906328_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.ADJ!MTB"
        threat_id = "2147906328"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 63 c1 4c 8d 44 24 20 4c 03 c0 66 90 b8 1f 85 eb 51 4d 8d 40 01 f7 e9 c1 fa 04 8b c2 c1 e8 1f 03 d0 0f be c2 6b d0 32 0f b6 c1 ff c1 2a c2 04 33 41 30 40 ff 83 f9 0c 7c d3}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_RK_2147906496_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.RK!MTB"
        threat_id = "2147906496"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8d 42 c3 30 44 15 e0 48 ff c2 48 83 fa 0d 72 f0}  //weight: 5, accuracy: High
        $x_1_2 = "Normaliz.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_WE_2147907065_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.WE!MTB"
        threat_id = "2147907065"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "arctic.pdb" ascii //weight: 1
        $x_1_2 = "start cmd /C \"color b && title Error && echo" ascii //weight: 1
        $x_1_3 = "certutil -hashfile " ascii //weight: 1
        $x_1_4 = "&& timeout /t 5" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_RPX_2147907701_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.RPX!MTB"
        threat_id = "2147907701"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {b8 95 20 4f 09 f7 e9 d1 fa 8b c2 c1 e8 1f 03 d0 0f be c2 6b d0 37 0f b6 c1 2a c2 04 39 41 30 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_RPX_2147907701_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.RPX!MTB"
        threat_id = "2147907701"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {f7 e9 d1 fa 8b c2 c1 e8 1f 03 d0 0f be c2 6b d0 37 0f b6 c1 2a c2 04 39 41 30 00 ff c1 4d 8d 40 01 83 f9 19}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_MKV_2147907846_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.MKV!MTB"
        threat_id = "2147907846"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {f7 ef 03 d7 c1 fa 05 8b c2 c1 e8 1f 03 d0 0f be c2 6b c8 38 40 0f b6 c7 2a c1 04 36 41 30 00 ff c7 4d 8d 40 ?? 83 ff 27 7c}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_ADZ_2147909778_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.ADZ!MTB"
        threat_id = "2147909778"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {33 d2 41 b8 00 80 00 00 49 8b cc ff 15 ?? ?? ?? ?? 8b 55 df 33 c9 44 8d 49 04 41 b8 00 30 00 00 ff 15 ?? ?? ?? ?? 4c 8b e0 4c 8d 4d df 44 8b 45 df 48 8b d0 b9 0b 00 00 00 ff 15}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_RR_2147910292_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.RR!MTB"
        threat_id = "2147910292"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8b c8 ff 15 ?? ?? ?? ?? 48 8b 5d ?? 48 2b 5d ?? 48 c1 fb 05 ff 15 ?? ?? ?? ?? 48 98 33 d2 48 f7 f3 48 63 d2 48 c1 e2 05 48 03 55 ?? 48 8d 8d ?? ?? ?? ?? e8}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_AH_2147915096_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.AH!MTB"
        threat_id = "2147915096"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "exec(compile(code,'payload_main.py','exec'), {'__name__':'__main__'})" ascii //weight: 10
        $x_20_2 = "code = zipfile.ZipFile(t).read('payload_main.py')" ascii //weight: 20
        $x_30_3 = "if 'payload_main.py' in names:" ascii //weight: 30
        $x_40_4 = "if _is_dir_main(t): return _try_file(os.path.join(t,'payload_main.py'))" ascii //weight: 40
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_AMAK_2147915536_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.AMAK!MTB"
        threat_id = "2147915536"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {b0 01 48 83 c4 38 c3 cc cc cc cc 80 79 05 00 74 1d 33 c0 0f 1f 84 00 00 00 00 00 8d 50 eb 30 14 01 48 ff c0 48 83 f8 04 72 f1 c6 41 05 00 48 8b c1 c3}  //weight: 1, accuracy: High
        $x_1_2 = {74 20 0f 1f 40 00 66 0f 1f 84 00 00 00 00 00 8d 48 eb 30 0c 02 48 ff c0 48 83 f8 07 72 f1 c6 42 08 00 4c 8d 42 07 48 8b cb 4c 8d 4c 24 48 e8 ?? ?? ?? ?? 48 8b c3 48 83 c4 30 5b c3}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Dacic_ARZ_2147920366_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.ARZ!MTB"
        threat_id = "2147920366"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {f7 eb d1 fa 8b c2 c1 e8 1f 03 d0 0f be c2 6b c8 37 0f b6 c3 2a c1 04 38 41 30 00 ff c3 4d 8d 40 01 83 fb 41 7c d5}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_NE_2147922730_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.NE!MTB"
        threat_id = "2147922730"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {49 ff ca b8 cd cc cc cc 41 f7 e0 c1 ea 03 0f b6 c2 c0 e0 02 8d 0c 10 02 c9 44 2a c1 41 80 c0 30 45 88 02 44 8b c2 85 d2 75 d6}  //weight: 3, accuracy: High
        $x_2_2 = {f7 e9 c1 fa ?? 8b c2 c1 e8 ?? 03 d0 0f be c2 6b d0 ?? 0f b6 c1 2a c2 04 30 41 30 ?? ff c1 4d 8d 40 ?? 83 f9 1d 7c}  //weight: 2, accuracy: Low
        $x_1_3 = {5c 00 78 00 36 00 34 00 5c 00 52 00 65 00 6c 00 65 00 61 00 73 00 65 00 5c 00 [0-47] 2e 00 70 00 64 00 62 00}  //weight: 1, accuracy: Low
        $x_1_4 = {5c 78 36 34 5c 52 65 6c 65 61 73 65 5c [0-47] 2e 70 64 62}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Dacic_DZ_2147925073_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.DZ!MTB"
        threat_id = "2147925073"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "certutil -hashfile" ascii //weight: 2
        $x_2_2 = "&& timeout /t 5" ascii //weight: 2
        $x_2_3 = "start cmd /C \"color b && title Error && echo" ascii //weight: 2
        $x_1_4 = "[ - ] LOADING HWID : WANNACRY" ascii //weight: 1
        $x_1_5 = "WANNACRY.exe" ascii //weight: 1
        $x_1_6 = "taskkill /f /im KsDumper.exe >nul 2>&1" ascii //weight: 1
        $x_1_7 = "\\\\.\\kprocesshacker" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_2_*) and 4 of ($x_1_*))) or
            ((3 of ($x_2_*) and 2 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Dacic_WWZ_2147925208_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.WWZ!MTB"
        threat_id = "2147925208"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {f7 e1 8b c1 2b c2 d1 e8 03 c2 c1 e8 05 0f be c0 6b d0 38 0f b6 c1 ff c1 2a c2 04 36 41 30 40 ?? 83 f9 0c 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_THK_2147925954_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.THK!MTB"
        threat_id = "2147925954"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {f7 eb 03 d3 c1 fa 05 8b c2 c1 e8 ?? 03 d0 0f be c2 6b c8 39 0f b6 c3 ff c3 2a c1 04 34 41 30 40 ff 83 fb 17 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_MPF_2147928261_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.MPF!MTB"
        threat_id = "2147928261"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 f7 e0 c1 ea 05 0f be c2 6b c8 3a 41 0f b6 c0 2a c1 04 33 41 30 01 41 ff c0 4d 8d 49 ?? 41 83 f8 04 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_TFZ_2147928977_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.TFZ!MTB"
        threat_id = "2147928977"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {f7 e9 03 d1 c1 fa 05 8b c2 c1 e8 1f 03 d0 0f be c2 6b d0 ?? 0f b6 c1 ff c1 2a c2 04 36 41 30 40 ff 83 f9 1d 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_OOZ_2147929145_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.OOZ!MTB"
        threat_id = "2147929145"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 f7 e8 41 03 d0 c1 fa 05 8b c2 c1 e8 ?? 03 d0 0f be c2 6b c8 3a 41 0f b6 c0 2a c1 04 31 41 30 01 41 ff c0 4d 8d 49 01 41 83 f8 0c 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_LOZ_2147929169_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.LOZ!MTB"
        threat_id = "2147929169"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 f7 e8 41 03 d0 c1 fa 05 8b c2 c1 e8 1f 03 d0 0f be c2 6b c8 33 41 0f b6 c0 2a c1 04 37 41 30 01 41 ff c0 4d 8d 49 ?? 41 83 f8 1d 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_NTJ_2147929303_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.NTJ!MTB"
        threat_id = "2147929303"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 f7 e8 c1 fa 04 8b c2 c1 e8 1f 03 d0 0f be c2 6b c8 ?? 41 0f b6 c0 2a c1 04 38 41 30 01 41 ff c0 4d 8d 49 ?? 41 83 f8 1c 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_AMCY_2147930694_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.AMCY!MTB"
        threat_id = "2147930694"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {66 66 0f 1f 84 00 00 00 00 00 b8 ?? ?? ?? ?? 4d 8d 40 01 f7 e9 d1 fa 8b c2 c1 e8 1f 03 d0 0f be c2 6b d0 37 0f b6 c1 ff c1 2a c2 04 35 41 30 40 ff 83 f9 1d 7c}  //weight: 3, accuracy: Low
        $x_1_2 = "taskkill.exe /f" ascii //weight: 1
        $x_1_3 = "Zc_AntiHitbox" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_AMCZ_2147930985_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.AMCZ!MTB"
        threat_id = "2147930985"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {f7 e9 c1 fa 04 8b c2 c1 e8 1f 03 d0 0f be c2 6b d0 35 0f b6 c1 ff c1 2a c2 04 36 41 30 40 ff 83 f9 1d}  //weight: 5, accuracy: High
        $x_2_2 = "taskkill /FI \"IMAGENAME eq wireshark*\" /IM * /F /T >nul 2>&1" ascii //weight: 2
        $x_2_3 = "taskkill /FI \"IMAGENAME eq processhacker*\" /IM * /F /T >nul 2>&1" ascii //weight: 2
        $x_1_4 = "sc stop KProcessHacker2 >nul 2>&1" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_UTD_2147934739_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.UTD!MTB"
        threat_id = "2147934739"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 f7 e8 c1 fa 04 8b c2 c1 e8 1f 03 d0 0f be c2 6b c8 34 41 0f b6 c0 2a c1 04 39 41 30 01 41 ff c0 4d 8d 49 01 41 83 f8 41 7c d0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_SEC_2147942173_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.SEC!MTB"
        threat_id = "2147942173"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "*u9JmmX*LFD9D1" ascii //weight: 2
        $x_1_2 = "tV#*vV9i4ex6zW" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_C_2147945427_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.C!MTB"
        threat_id = "2147945427"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b 4d 10 33 ca 89 4d 18 8b 4d 18 8b 45 10 c1 e9 ?? 03 c1 89 45 10 8b 4d 10 8b 45 18 3b c8 75}  //weight: 30, accuracy: Low
        $x_20_2 = {8b 44 24 70 c1 e9 ?? 33 c1 89 44 24 70 8b ?? ?? ?? ?? 00 8b 44 24 70 3b c1 75}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_C_2147945427_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.C!MTB"
        threat_id = "2147945427"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "[--no-wallets] [--keep] [--install] [--self-delete]" ascii //weight: 30
        $x_20_2 = "stealer [--out <dir>] [--webhook <url>] [--auth <token>]" ascii //weight: 20
        $x_10_3 = "attachments\":[{\"type\":\"file\",\"payload\":{\"token\":" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_C_2147945427_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.C!MTB"
        threat_id = "2147945427"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "app_bound_encrypted_key" ascii //weight: 2
        $x_2_2 = "chrome_appbound_key.txt" ascii //weight: 2
        $x_2_3 = "SELECT host_key, name, encrypted_value FROM cookies;" ascii //weight: 2
        $x_2_4 = "SELECT origin_url, username_value, password_value FROM logins;" ascii //weight: 2
        $x_2_5 = "SELECT guid, name_on_card, expiration_month, expiration_year, card_number_encrypted FROM credit_cards;" ascii //weight: 2
        $x_1_6 = "ReflectiveLoader" ascii //weight: 1
        $x_1_7 = "User Data" ascii //weight: 1
        $x_1_8 = "Login Data" ascii //weight: 1
        $x_1_9 = "chrome_decrypt.log" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_GXU_2147952345_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.GXU!MTB"
        threat_id = "2147952345"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {45 8a 08 41 0f be c9 66 41 89 ca 89 84 24 ?? ?? ?? ?? 44 8a 4c 24 ?? 41 80 e1 ?? 44 88 8c 24 ?? ?? ?? ?? 66 44 89 54 54 ?? 48 8b 94 24 ?? ?? ?? ?? 48 83 c2 ?? 48 89 94 24 ?? ?? ?? ?? 66 44 8b 54 24 ?? 66 41 81 f2 ?? ?? 66 44 89 94 24 ?? ?? ?? ?? 48 83 fa}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_AHB_2147956311_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.AHB!MTB"
        threat_id = "2147956311"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 33 d1 48 b9 ?? ?? ?? ?? ?? ?? ?? ?? 48 8b c2 48 c1 e0 ?? 48 33 c2 48 33 c1 48 89 43 ?? 0f 31 48 c1 e2 ?? 48 8d 4d 10 48 0b c2 48 33 c1}  //weight: 30, accuracy: Low
        $x_20_2 = {0f b6 c8 48 8d 46 ?? 8b e9 48 0f 44 de 83 f5 ?? 84 c9 48 0f 44 c6 48 8b 30 44 38 66 19 74}  //weight: 20, accuracy: Low
        $x_10_3 = "msedge.crashpad_%u_%04X" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_AHB_2147956311_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.AHB!MTB"
        threat_id = "2147956311"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 33 d1 48 b9 ?? ?? ?? ?? ?? ?? ?? ?? 48 8b c2 48 c1 e0 ?? 48 33 c2 48 33 c1 48 89 43 ?? 0f 31 48 c1 e2 ?? 48 8d 4d 10 48 0b c2 48 33 c1}  //weight: 30, accuracy: Low
        $x_20_2 = "WARNING: Analysis environment detected" ascii //weight: 20
        $x_10_3 = "Obfuscation may be compromised" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_SXA_2147961237_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.SXA!MTB"
        threat_id = "2147961237"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "34"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "steal token" ascii //weight: 10
        $x_10_2 = "Keylogger started" ascii //weight: 10
        $x_5_3 = "BrowserPivot injection" ascii //weight: 5
        $x_5_4 = "Taking screenshot" ascii //weight: 5
        $x_2_5 = "Credential module" ascii //weight: 2
        $x_2_6 = "Stealth features" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_AHC_2147962336_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.AHC!MTB"
        threat_id = "2147962336"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "DLL Proxy Error" ascii //weight: 20
        $x_30_2 = "Failed to get address of curl_easy_setopt" ascii //weight: 30
        $x_50_3 = {48 89 55 e0 48 8b 00 48 89 45 e8 48 8b 4d e8 8b 55 18 48 8b 45 10 4c 8b 4d f0 49 89 c8 48 89 c1 41 ff d1}  //weight: 50, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_MK_2147966029_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.MK!MTB"
        threat_id = "2147966029"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {4d 09 c3 4d 09 de 48 b9 ?? ?? ?? ?? ?? ?? ?? ?? 4c 31 f1 49 c1 e7 ?? 48 c1 e3 ?? 4c 09 fb 49 c1 e4 ?? 49 09 dc 49 c1 e1 ?? 4d 09 e1 c1 e7 18}  //weight: 20, accuracy: Low
        $x_15_2 = {48 09 ca 49 c1 e2 ?? 49 09 d2 48 c1 e5 ?? 4c 09 d5 41 c1 e3 ?? 49 09 eb 44 0f b6 94 24 ?? ?? ?? ?? 41 c1 e0 ?? 4d 09 d8 0f b6 94 24}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_MK_2147966029_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.MK!MTB"
        threat_id = "2147966029"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {69 c9 6d 4e c6 41 81 c1 39 30 00 00 89 ca 81 e2 ff 0f 00 00 8d 54 17 08 41 89 c8 41 c1 e8 10 44 30 04 16 83 e8 01}  //weight: 20, accuracy: High
        $x_10_2 = {89 c8 35 37 21 c0 71 41 89 c1 41 c1 e1 0d 44 31 c8 41 89 c1 41 c1 e9 11 44 31 c8 41 89 c1 41 c1 e1 05 44 31 c8 41 32 04 12 41 88 04 10 48 83 c2 01 81 e9 4f 86 c8 61 48 39 da}  //weight: 10, accuracy: High
        $x_5_3 = "58efc16570945fde8369c72760bbfd74" wide //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_SXB_2147966825_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.SXB!MTB"
        threat_id = "2147966825"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "75"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "[+] Token stolen from PID %d: Successful" ascii //weight: 30
        $x_20_2 = "[*] Thread is now impersonating target user" ascii //weight: 20
        $x_15_3 = "Usage: steal_token <pid> [access_mask] [store]" ascii //weight: 15
        $x_10_4 = "[*] Use 'keylog dump' to view captured keys" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_AHA_2147967062_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.AHA!MTB"
        threat_id = "2147967062"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8b 45 10 41 8b c8 48 03 c8 48 33 ce 48 89 4d 08 48 8b 45 08 48 8b 4d 08 a8 ?? 75}  //weight: 30, accuracy: Low
        $x_20_2 = {49 0f af ca 49 8b c1 49 33 cb 48 89 4d 20 48 8b 4d 20 48 f7 e1 48 8b c1 48 2b c2 48 d1}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_AHD_2147967321_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.AHD!MTB"
        threat_id = "2147967321"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "MASTER-KEY-SECRET-12345abcde" ascii //weight: 20
        $x_30_2 = {48 bf cb 8d c9 ce d0 d5 d4 00 49 bf c3 cc c9 d0 d0 c5 d2 00 48 bd 2e 6b 65 79 6c 6f 67 2d 49 bc 8e cb c5 d9 cc cf c7 8d}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_YBG_2147971934_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.YBG!MTB"
        threat_id = "2147971934"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {c1 e1 0d 33 c8 8b d1 c1 ea 11 33 d1 8b c2 c1 e0 05 33 c2 8b c8 c1 e9 08 32 c8 41 30 09 49 ff c1 49 83 ea 01 75 d8}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_ARAX_2147973011_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.ARAX!MTB"
        threat_id = "2147973011"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {8b 4c 24 08 8b 44 24 08 81 f1 ?? ?? ?? ?? c1 f9 07 c1 e0 0d 33 c8 8b 44 24 08 33 c8 89 4c 24 08 83 ea 01 75 db}  //weight: 8, accuracy: Low
        $x_2_2 = "SetPayloadModule" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_GVD_2147977332_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.GVD!MTB"
        threat_id = "2147977332"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "aim.silent_method" ascii //weight: 2
        $x_2_2 = "esp.bot_box_color" ascii //weight: 2
        $x_2_3 = "esp.loot_ammo" ascii //weight: 2
        $x_2_4 = "killfx.enabled" ascii //weight: 2
        $x_2_5 = "raycast" ascii //weight: 2
        $x_2_6 = "world.fog" ascii //weight: 2
        $x_2_7 = "TextChatService" ascii //weight: 2
        $x_2_8 = "CurrentCamera" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (4 of ($x*))
}

rule Trojan_Win64_Dacic_YBD_2147977922_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.YBD!MTB"
        threat_id = "2147977922"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {8a 02 34 3c 88 02 48 ff c2 8a 02 34 e8 88 02 48 ff c2 48 ff ce 75 e9}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_KK_2147978330_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.KK!MTB"
        threat_id = "2147978330"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {45 69 c0 6d 4e c6 41 41 81 c0 39 30 00 00 41 8b c8 c1 e9 10 88 4c 15 b0 48 ff c2 48 81 fa 00 02 00 00 75}  //weight: 20, accuracy: High
        $x_10_2 = "venom.bank" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_KK_2147978330_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.KK!MTB"
        threat_id = "2147978330"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {45 69 c0 6d 4e c6 41 41 81 c0 39 30 00 00 41 8b c8 c1 e9 10 88 4c 15 c0 48 ff c2 48 81 fa 00 02 00 00 75}  //weight: 20, accuracy: High
        $x_10_2 = "venom.bank" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_KK_2147978330_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.KK!MTB"
        threat_id = "2147978330"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "26"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {45 69 c0 6d 4e c6 41 41 81 c0 39 30 00 00 41 8b c0 c1 e8 10 42 30 04 0a 48 ff c2 48 3b d6 7c}  //weight: 20, accuracy: High
        $x_3_2 = "venom.bank" ascii //weight: 3
        $x_2_3 = "%s\\venomlog.txt" ascii //weight: 2
        $x_1_4 = "%s\\v%lu.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_KK_2147978330_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.KK!MTB"
        threat_id = "2147978330"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {b8 1f 85 eb 51 4d 8b c2 f7 e1 49 83 ea 04 c1 ea 05 6b c2 64 2b c8 8b c1 8b ca 41 8b 04 81 41 89 02 41 3b d7}  //weight: 20, accuracy: High
        $x_10_2 = {0f b6 0c 02 41 32 0c 01 48 ff c0 44 0a d1 49 3b c0}  //weight: 10, accuracy: High
        $x_5_3 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_KK_2147978330_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.KK!MTB"
        threat_id = "2147978330"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8a 54 05 00 89 d1 83 f2 36 83 f1 5c 88 94 03 d0 00 00 00 88 8c 03 10 01 00 00 48 ff c0 48 83 f8 40}  //weight: 20, accuracy: High
        $x_10_2 = "@Inside checkIn, got exception" ascii //weight: 10
        $x_5_3 = "@file browser issued listing" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_KK_2147978330_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.KK!MTB"
        threat_id = "2147978330"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "WinRateStealer" ascii //weight: 5
        $x_4_2 = "[StartChromiumGrabber] ABE get key" ascii //weight: 4
        $x_3_3 = "[CryptoExtensionsGrabber]" ascii //weight: 3
        $x_2_4 = "[StartGeckoGrabber] Starting Gecko grabber..." ascii //weight: 2
        $x_1_5 = "[LootCollector] total cap reached, skipping" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_B_2147978857_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.B!MTB"
        threat_id = "2147978857"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "ProgramData\\SmithGuard\\SmithGuard.exe" ascii //weight: 30
        $x_20_2 = "+%d path(s), +%d proc(s), behavior-monitor-off=%s" ascii //weight: 20
        $x_10_3 = "{\"type\":\"hello\",\"host\":\"%s\",\"user\":\"%s\",\"mac\":\"%s\",\"admin\":%d,\"ver\":\"%s\"}" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_B_2147978857_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.B!MTB"
        threat_id = "2147978857"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "[keylog] SetWindowsHookExW failed:" ascii //weight: 40
        $x_30_2 = "[discord_inject] skipped (no webhook script from server)" ascii //weight: 30
        $x_20_3 = "[error] rdp: no relay ip (client discovery failed)rdp stopped" ascii //weight: 20
        $x_10_4 = "[error] webcam: no relay ip (client discovery failed)" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_A_2147979496_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.A!MTB"
        threat_id = "2147979496"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "[AGNT] RunPayload persistent loop started." ascii //weight: 30
        $x_20_2 = "[-] Connect failed. Retrying in 5s..." ascii //weight: 20
        $x_10_3 = "[AGNT] Connecting to C2 server" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_AA_2147979619_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.AA!MTB"
        threat_id = "2147979619"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {0f b6 c1 43 32 44 13 fe 41 88 42 fe 41 8d 14 3a 02 ca 80 e1 ?? 0f b6 c1 42 32 44 13 fe 41 88 42 ff fe c1 02 ca}  //weight: 15, accuracy: Low
        $x_10_2 = {0f b6 c1 43 32 04 14 41 88 42 ?? 80 c1 ?? 02 ca 80 e1}  //weight: 10, accuracy: Low
        $x_3_3 = "Binance" ascii //weight: 3
        $x_2_4 = "Coin98" ascii //weight: 2
        $x_7_5 = "Trust Wallet" ascii //weight: 7
        $x_8_6 = "PaliWallet" ascii //weight: 8
        $x_5_7 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_NAS_2147980292_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.NAS!MTB"
        threat_id = "2147980292"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {76 61 6c 6f 72 61 6e 74 2d 61 70 69 2e 63 6f 6d ?? ?? ?? ?? ?? ?? ?? ?? 72 69 6f 74 43 6c 69 65 6e 74 56 65 72 73 69 6f 6e ?? ?? ?? ?? ?? ?? ?? 58 2d 52 69 6f 74 2d 45 6e 74 69 74 6c 65 6d 65 6e 74 73 2d 4a 57 54 3a 20}  //weight: 2, accuracy: Low
        $x_1_2 = {58 2d 52 69 6f 74 2d 43 6c 69 65 6e 74 50 6c 61 74 66 6f 72 6d 3a 20 ?? 58 2d 52 69 6f 74 2d 43 6c 69 65 6e 74 56 65 72 73 69 6f 6e 3a 20}  //weight: 1, accuracy: Low
        $x_1_3 = "/parties/v1/players/" ascii //weight: 1
        $x_1_4 = "CurrentPartyID" ascii //weight: 1
        $x_1_5 = "OIKQt0IJMWWHU+GuSz4d27lqt72nMFAk1yBe6VWJsbcBW+I4xxj/ZKpbCQcCAwEA" ascii //weight: 1
        $x_1_6 = "/parties/v1/parties/" ascii //weight: 1
        $x_1_7 = "MFA Bypass: searching session..." ascii //weight: 1
        $x_1_8 = "MFA Bypass: session ready" ascii //weight: 1
        $x_1_9 = "T73MmXfxP4Hv3pI9+9ydnkzc3uZ+4LZbONVCyjJHcndeOcTzw2VIcJP5gVAxgaW" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_D_2147981278_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.D!MTB"
        threat_id = "2147981278"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {0f be c2 6b c8 ?? 32 8c 15 30 01 00 00 80 f1 5b 48 8d 44 24 30 4c 39 7c 24 48 48 0f 47 44 24 30 88 0c 10 49 03 d6 48 3b d3 72 ?? 0f 57 c0 0f 11 44 24 50}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_AS_2147981807_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.AS!MTB"
        threat_id = "2147981807"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {89 44 24 6c 48 8d 44 24 6c 45 31 c9 49 89 ea 89 4c 24 48 44 8d 43 c0 48 8b 4c 24 78 49 29 fa}  //weight: 5, accuracy: High
        $x_10_2 = "0m injection complete - Press enter to close" ascii //weight: 10
        $x_3_3 = "loader payload could not be unpacked" ascii //weight: 3
        $x_2_4 = "0m webhook failed" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_2147985012_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic!atmn"
        threat_id = "2147985012"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "PROTOCOL__TASK_TYPE__STEALER_GRAB_CREDENTIALS" ascii //weight: 3
        $x_3_2 = "PROTOCOL__TASK_TYPE__STEALER_GRAB_COOKIES" ascii //weight: 3
        $x_3_3 = "PROTOCOL__REPORT_TYPE__WALLET_THEFT_EXECUTE" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (2 of ($x*))
}

rule Trojan_Win64_Dacic_Y_2147985659_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.Y!MTB"
        threat_id = "2147985659"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "Low"
    strings:
        $x_40_1 = {48 01 d2 8b 40 ?? 48 01 ca 0f b7 04 02 48 8d 04 81 42 8b 14 00 48 01 ca eb}  //weight: 40, accuracy: Low
        $x_30_2 = "run_stealer_zip" ascii //weight: 30
        $x_20_3 = "clipper_start" ascii //weight: 20
        $x_10_4 = "clipper_stop" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Dacic_Z_2147985677_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Dacic.Z!MTB"
        threat_id = "2147985677"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "OK|keylog already running" ascii //weight: 40
        $x_30_2 = "OK|unpersisted" ascii //weight: 30
        $x_20_3 = "OK|spreader already running" ascii //weight: 20
        $x_10_4 = "ERR|usage KILLSWITCH <1..1440 minutes>" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

