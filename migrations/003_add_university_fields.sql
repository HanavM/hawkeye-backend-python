-- Migration: Add University to UserProfiles and Reporter_University to Reports
-- Run this against hawkeye-DB-test

ALTER TABLE dbo.UserProfiles
ADD University NVARCHAR(100) NULL;

ALTER TABLE dbo.Reports
ADD Reporter_University NVARCHAR(100) NULL;
