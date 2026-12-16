-- OAI AMF's simple scenario reads the subscriber's AKA key from MySQL
-- (`users`: key, sqn, rand, OPc). Same public test credentials as the UERANSIM
-- templates. The interop rig starts mysql with an empty data dir every run.
CREATE TABLE `users` (
  `imsi` varchar(15) NOT NULL,
  `key` varbinary(16) NOT NULL,
  `sqn` bigint(20) unsigned NOT NULL,
  `rand` varbinary(16) NOT NULL,
  `OPc` varbinary(16) DEFAULT NULL,
  PRIMARY KEY (`imsi`)
) ENGINE=InnoDB DEFAULT CHARSET=latin1;
INSERT INTO `users` (`imsi`, `key`, `sqn`, `rand`, `OPc`) VALUES
  ('@IMSI_DB@',  0x8baf473f2f8fd09487cccbd7097c6862, 0, 0x00000000000000000000000000000000, 0x8e27b6af0e692e750f32667a3b14605d),
  ('@IMSI2_DB@', 0x8baf473f2f8fd09487cccbd7097c6862, 0, 0x00000000000000000000000000000000, 0x8e27b6af0e692e750f32667a3b14605d);
