-- Modify "api_key" table
ALTER TABLE `opencoze`.`api_key` AUTO_INCREMENT 7561733003416698880, ADD COLUMN `origin_api_key` varchar(255) NOT NULL COMMENT "origin api key";
-- Modify "conversation" table
ALTER TABLE `opencoze`.`conversation` AUTO_INCREMENT 7553217852237414400, MODIFY COLUMN `name` varchar(255) NULL DEFAULT "" COMMENT "conversation name";
-- Modify "single_agent_draft" table
ALTER TABLE `opencoze`.`single_agent_draft` AUTO_INCREMENT 57;
-- Modify "space" table
ALTER TABLE `opencoze`.`space` AUTO_INCREMENT 7548018420512456704;
-- Modify "template" table
ALTER TABLE `opencoze`.`template` AUTO_INCREMENT 46;
-- Modify "user" table
ALTER TABLE `opencoze`.`user` AUTO_INCREMENT 7548018420504068096;
