// The blocks the 404 page knows by hash: genesis, and the one each post is
// dated by. A post without an entry here still works, its block is just
// "not found". Fields as `bitcoin-cli getblock` names them.

export const BLOCKS = {
    "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f": {
        height: 0, version: 1, time: 1231006505, mediantime: 1231006505, nonce: 2083236893, bits: 0x1d00ffff,
        merkleroot: "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
        previousblockhash: null,
        nTx: 1, size: 285, weight: 1140,
    },
    "00000000000000000000a9bbafec4c39ebc3ce5665952a72bea7afc521d15f1b": {
        height: 945397, version: 536870912, time: 1776383187, mediantime: 1776378676, nonce: 2966390260, bits: 0x17020684,
        merkleroot: "26c4798907fdbf791c5f27f3cab06a7aaed57fb216f869358d4b843a332aa5f2",
        previousblockhash: "000000000000000000013b9b50e1276ffbaef0879482af9e8158e370650d8fc0",
        nTx: 4482, size: 1653586, weight: 3993217,
    },
    "0000000000000000000046634583655a28f5a33ea25bb8b6e6037ec5340e2072": {
        height: 964066, version: 567943168, time: 1787701774, mediantime: 1787700250, nonce: 2806328159, bits: 0x17023cc1,
        merkleroot: "61f426b3ca39a71a50da9931ce96f77d25fb8be207be73466c7852502e93aba5",
        previousblockhash: "00000000000000000001d04aafdb681c0b22ae0214d185a0c4da75fad08535bf",
        nTx: 4406, size: 1526915, weight: 3993341,
    },
    "00000000000000000001616fe9c119f33ac96ac74dc7e144b5dc76b381e0e770": {
        height: 969228, version: 1073676288, time: 1790726194, mediantime: 1790723985, nonce: 1121016232, bits: 0x17021ec5,
        merkleroot: "c8a2cf216c95308315903da4c65742a4c934969ba82a6d8607b144c0207ce932",
        previousblockhash: "000000000000000000016d997d7a086964d915d5e298325f12cabce574caae80",
        nTx: 4455, size: 1676473, weight: 3994078,
    },
    "00000000000000000000b5ecab32f60ac90a9c6eebf327e62dc8ed4d053ebe7e": {
        height: 969369, version: 537149440, time: 1790812778, mediantime: 1790810666, nonce: 1569731412, bits: 0x17021ec5,
        merkleroot: "e8ff92ad0e7313de93cae6e447503ac8c0cf7cd5ef732c11636ed6fa94d7dd68",
        previousblockhash: "00000000000000000001be5bbf4fd7fc6b181a4191158425a4e59a8fd3e8da74",
        nTx: 5818, size: 1565238, weight: 3992805,
    },
};
