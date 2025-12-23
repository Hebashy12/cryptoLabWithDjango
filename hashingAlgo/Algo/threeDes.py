from hashingAlgo.Algo.des import *


def simple_3des_encrypt(plaintext, key1, key2, key3):
    step1 = simple_des_encrypt(plaintext, key1)
    step2 = simple_des_decrypt(step1, key2)
    step3 = simple_des_encrypt(step2, key3)
    return step3


def simple_3des_decrypt(ciphertext, key1, key2, key3):
    step1 = simple_des_decrypt(ciphertext, key3)
    step2 = simple_des_encrypt(step1, key2)
    step3 = simple_des_decrypt(step2, key1)
    return step3
