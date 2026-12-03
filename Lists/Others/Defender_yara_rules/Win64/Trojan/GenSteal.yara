rule Trojan_Win64_GenSteal_DA_2147983379_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/GenSteal.DA!MTB"
        threat_id = "2147983379"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "GenSteal"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {69 50 d4 73 db 60 7e e1 23 27 d8 69 da 8c ea cf ab c2 68 48 f8 c0 37 96 7b 2e c9 1e c2 d3 1a 98 5c 54 25 4d b5 59 ae 6a 8e fd d3 41 44 b6 d3 f9 f1 6b ce c0 a5 f2 55 16 65 a3 29 5e 94 70 44 d6 7e 5b 5c be c9 4e ce 7f 51 51 b8 12 a9 de db bb 2e ff}  //weight: 10, accuracy: High
        $x_10_2 = {78 70 94 95 19 7f fc 69 7f a9 d8 7b 10 0e b9 90 f2 f9 96 11 14 0e b3 fa 31 d6 51 cc a1 f6 35 d7 2b 79 d8 f2 b4 de 6f 6b a3 f3 c8 ca 00 d9 79 90 36 a6 61 60 ae 22 7a 36 b9 41 0e d0 c1 c2 f8 bf f5 6e 96 6b 58 4c d2 84 81 e6 3e b2 a6 1d 55 70 d9 94 3f d4 12 ee 62 8f 37 a9 2d 92 b9 9d 8e c9 79 35 85 88 d6 5c 2b 03 5d 4e d1 4d 7a 86 c3 83 0b a9}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

