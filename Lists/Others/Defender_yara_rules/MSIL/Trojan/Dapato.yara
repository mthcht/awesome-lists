rule Trojan_MSIL_Dapato_DA_2147780708_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.DA!MTB"
        threat_id = "2147780708"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {06 0b 02 6f ?? ?? ?? 0a 0c 2b 32 02 07 6f ?? ?? ?? 0a 28 ?? ?? ?? 0a 28 ?? ?? ?? 0a 28 ?? ?? ?? 06 da 0d 06 09 28 ?? ?? ?? 0a 28 ?? ?? ?? 0a 28 ?? ?? ?? 0a 0a 07 28 ?? ?? ?? 06 d6 0b 07 08 32 ca}  //weight: 1, accuracy: Low
        $x_1_2 = "CreateInstance" ascii //weight: 1
        $x_1_3 = "Activator" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Dapato_2147825923_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato!MTB"
        threat_id = "2147825923"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {fa 25 33 00 16 00 00 01 00 00 00 3d 00 00 00 07 00 00 00 12}  //weight: 3, accuracy: High
        $x_1_2 = "BouncyCastle.Crypto" ascii //weight: 1
        $x_1_3 = "Org.BouncyCastle.Bcpg.OpenPgp" ascii //weight: 1
        $x_1_4 = "get_OSVersion" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Dapato_AD_2147846723_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.AD!MTB"
        threat_id = "2147846723"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0a 2c 13 07 2c 04 16 0b 2b 0c 72 f5 02 00 70 28 ?? ?? ?? 0a 16 2a 09 17 58 0d 09 08 8e 69 32 d3 72 1d 03 00 70}  //weight: 2, accuracy: Low
        $x_1_2 = "CallCoreInstall.exe" wide //weight: 1
        $x_1_3 = "alsopwnrun" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Dapato_AD_2147846723_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.AD!MTB"
        threat_id = "2147846723"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {13 04 11 04 2c 16 00 06 28 ?? 00 00 0a 00 72 ?? 00 00 70 28 ?? 00 00 0a 00 00 2b 0d 00 72 ?? 00 00 70 28 ?? 00 00 0a 00 00 00 de 05}  //weight: 2, accuracy: Low
        $x_1_2 = "source\\repos\\AnyDeskAdd.exe\\AnyDeskAdd.exe\\obj\\Debug\\AnyDeskAdd.exe.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Dapato_ABQE_2147896717_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.ABQE!MTB"
        threat_id = "2147896717"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {09 19 06 5a 6f ?? ?? ?? 0a 0b 07 1f 39 fe 02 13 07 11 07 2c 0b 07 1f 41 59 1f 0a 58 d1 0b 2b 06 07 1f 30 59 d1 0b 09 19 06 5a 17 58 6f ?? ?? ?? 0a 0c 08 1f 39 fe 02 13 08 11 08 2c 0b 08 1f 41 59 1f 0a 58 d1 0c 2b 06 08 1f 30 59 d1 0c 11 05 06 1f 10 07 5a 08 58 d2 9c 06 17 58 0a 06 11 04 fe 04 13 09 11 09 2d 98}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Dapato_ARA_2147913776_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.ARA!MTB"
        threat_id = "2147913776"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "\\WallpaperX.pdb" ascii //weight: 2
        $x_2_2 = "config.txt" ascii //weight: 2
        $x_2_3 = "ROOM_KEY" ascii //weight: 2
        $x_2_4 = "log.txt" ascii //weight: 2
        $x_2_5 = "DownloadFileFromURL" ascii //weight: 2
        $x_2_6 = "UploadData" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Dapato_SH_2147917074_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.SH!MTB"
        threat_id = "2147917074"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {28 1c 00 00 0a 7e 0d 00 00 04 07 06 6f ?? ?? ?? 0a 28 ?? ?? ?? 0a 0d 28 ?? ?? ?? 0a 09 16 09 8e 69 6f ?? ?? ?? 0a 28 ?? ?? ?? 0a 13 04 7e 10 00 00 04 2c 08 02 11 04 28 1d 00 00 06 11 04 13 05 de 06}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Dapato_AJIA_2147930034_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.AJIA!MTB"
        threat_id = "2147930034"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {06 16 1e 6f ?? 00 00 0a 0c 06 1e 6f ?? 00 00 0a 0a 08 18 28 ?? 00 00 0a 0d 07 09 d1 8c ?? 00 00 01 28 ?? 00 00 0a 0b 00 06 6f ?? 00 00 0a 16 fe 02 13 08 11 08 2d c8 07 28 ?? 00 00 0a 13 04 11 04 28 ?? 00 00 0a 13 05 11 05}  //weight: 4, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Dapato_GPPC_2147932421_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.GPPC!MTB"
        threat_id = "2147932421"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {07 09 07 8e b7 5d 91 61 02 50 09 17 d6 02 50 8e b7 5d 91 da}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Dapato_AMDG_2147932966_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.AMDG!MTB"
        threat_id = "2147932966"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {11 36 11 34 16 6f ?? 00 00 0a 61 d2 13 36 20 ?? ?? ?? ?? 7e}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Dapato_NP_2147940058_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.NP!MTB"
        threat_id = "2147940058"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {02 28 07 00 00 06 00 00 72 13 00 00 70 28 23 00 00 0a 8e 69 17 fe 02 0c 08 2c 14 00 72 13 00 00 70 28 23 00 00 0a 16 9a}  //weight: 3, accuracy: High
        $x_1_2 = "Knocker.Properties.Resources" ascii //weight: 1
        $x_1_3 = "knksvc.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Dapato_AB_2147959514_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.AB!AMTB"
        threat_id = "2147959514"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "VanillaRatStub" ascii //weight: 2
        $x_1_2 = "safepal.in.net" ascii //weight: 1
        $x_1_3 = "KillClient" ascii //weight: 1
        $x_1_4 = "pureeats.in.net" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_1_*))) or
            ((1 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_Dapato_ABDM_2147965563_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.ABDM!MTB"
        threat_id = "2147965563"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {25 16 02 7c ?? 00 00 04 28 ?? 00 00 0a 6f ?? 00 00 0a 25 17 02 7c ?? 00 00 04 28 ?? 00 00 0a 6f ?? 00 00 0a 25 18 02 7c ?? 00 00 04 28 ?? 00 00 0a 6f ?? 00 00 0a 06 fe ?? 5f 00 00 06 73 ?? 00 00 0a 28 ?? 00 00 2b 7e ?? 00 00 04 25 2d 17 26}  //weight: 5, accuracy: Low
        $x_4_2 = {25 2d 17 26 7e ?? 00 00 04 fe ?? 45 00 00 06 73 ?? 00 00 0a 25 80 ?? 00 00 04 7d ?? 00 00 04 06 7e ?? 00 00 04 25 2d 17 26}  //weight: 4, accuracy: Low
        $x_1_3 = "GetPixel" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Dapato_SX_2147968517_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.SX!MTB"
        threat_id = "2147968517"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {08 16 07 20 00 01 00 00 6f 1a 00 00 0a d2 9c 11 04 11 0c 17 6a 28 1d 00 00 0a 1f 40 12 0d 28 ?? 00 00 06 13 0e 11 0e 2c 25 00 11 04 11 0c 08 17 12 0f 28 ?? 00 00 06 26}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Dapato_ARR_2147970484_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.ARR!MTB"
        threat_id = "2147970484"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {2d 3f 02 16 25 0a 7d ?? ?? 00 04 02 07 7d ?? ?? 00 04 02 7c ?? ?? 00 04 12 01 02}  //weight: 11, accuracy: Low
        $x_9_2 = "$d02ef13a-9520-441c-b2f1-bd2c24f0ce4a" ascii //weight: 9
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Dapato_ARR_2147970484_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.ARR!MTB"
        threat_id = "2147970484"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "$fd84944c-1cf8-4138-ab92-984fef7e6a44" ascii //weight: 10
        $x_6_2 = "ALMOSHKIL_V24232.My.Resources" ascii //weight: 6
        $x_4_3 = "HELLOWORD.exe" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Dapato_BA_2147971518_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.BA!MTB"
        threat_id = "2147971518"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {74 3a 00 00 01 25 72 f4 00 00 70 ?? ?? 00 00 0a 75 34 00 00 01 25 2d 06 26 72 01 00 00 70 0c 72 00 01 00 70 ?? ?? 00 00 0a 75 34 00 00 01 25 2d 06 26 72 01 00 00 70 0d 08 ?? ?? 00 00 0a 72 1a 01 00 70 ?? ?? 00 00 0a 2d 36 08 ?? ?? 00 00 0a 72 28 01 00 70}  //weight: 2, accuracy: Low
        $x_1_2 = "Invoke" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Dapato_SES_2147977544_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.SES!MTB"
        threat_id = "2147977544"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {0b 07 06 72 ?? 00 00 70 28 ?? 00 00 0a 72 04 02 00 70 6f ?? 00 00 0a 1f 64 73 07 00 00 0a 1f 10 6f ?? 00 00 0a 28 ?? 00 00 0a 72 ?? ?? ?? 70 6f ?? 00 00 0a 6f ?? 00 00 0a 17 73 0a 00 00 0a 0c 08 02 16 02 8e 69 6f ?? 00 00 0a 08 6f ?? 00 00 0a de 0a 08 2c 06 08 6f ?? 00 00 0a dc 07 6f ?? 00 00 0a 0d de 14 07 2c 06 07 6f ?? 00 00 0a dc}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Dapato_AZ_2147983669_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Dapato.AZ!MTB"
        threat_id = "2147983669"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Dapato"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {0a 06 16 02 71 b2 00 00 02 8c b2 00 00 02 a2 06 17 03 a2 28}  //weight: 3, accuracy: High
        $x_15_2 = "$a13b191c-5138-41b1-b1cd-69dbce909e42" ascii //weight: 15
        $x_2_3 = {07 08 72 0b 04 00 70 06 28 ?? ?? ?? ?? de 18 02 06 16}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

