-- Migration: Add Is_Verified flag to Reports table
-- Run this against hawkeye-DB-test

ALTER TABLE dbo.Reports
ADD Is_Verified BIT NOT NULL DEFAULT 0;
