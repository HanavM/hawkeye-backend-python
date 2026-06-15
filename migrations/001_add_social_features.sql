-- Migration: Add views, upvotes, and comments to Reports
-- Run this against hawkeye-DB-test

-- 1. Add Views counter to Reports table
ALTER TABLE dbo.Reports
ADD Views INT NOT NULL DEFAULT 0;

-- 2. ReportUpvotes — one row per (user, report) pair
--    Prevents duplicate upvotes. Upvote count = COUNT(*) WHERE ReportID = ?
CREATE TABLE dbo.ReportUpvotes (
    ID            INT            NOT NULL PRIMARY KEY IDENTITY,
    ReportID      INT            NOT NULL,
    UserProfileID INT            NOT NULL,
    Created_At    DATETIME       NOT NULL DEFAULT GETDATE(),
    CONSTRAINT UQ_ReportUpvotes UNIQUE (ReportID, UserProfileID),
    CONSTRAINT FK_ReportUpvotes_Report
        FOREIGN KEY (ReportID) REFERENCES dbo.Reports(ID) ON DELETE CASCADE,
    CONSTRAINT FK_ReportUpvotes_User
        FOREIGN KEY (UserProfileID) REFERENCES dbo.UserProfiles(ID) ON DELETE CASCADE
);

-- 3. ReportComments — top-level comments and nested replies
--    ParentCommentID = NULL  → top-level comment on a report
--    ParentCommentID = <id>  → reply to that comment (one level of nesting is enough;
--                              deeper nesting just keeps pointing to the immediate parent)
CREATE TABLE dbo.ReportComments (
    ID              INT            NOT NULL PRIMARY KEY IDENTITY,
    ReportID        INT            NOT NULL,
    UserProfileID   INT            NOT NULL,
    ParentCommentID INT            NULL,        -- NULL = top-level
    Comment_Text    NVARCHAR(2000) NOT NULL,
    Created_At      DATETIME       NOT NULL DEFAULT GETDATE(),
    CONSTRAINT FK_ReportComments_Report
        FOREIGN KEY (ReportID) REFERENCES dbo.Reports(ID) ON DELETE CASCADE,
    CONSTRAINT FK_ReportComments_User
        FOREIGN KEY (UserProfileID) REFERENCES dbo.UserProfiles(ID),
    CONSTRAINT FK_ReportComments_Parent
        FOREIGN KEY (ParentCommentID) REFERENCES dbo.ReportComments(ID)
);

CREATE INDEX IX_ReportComments_ReportID ON dbo.ReportComments(ReportID);
CREATE INDEX IX_ReportComments_Parent   ON dbo.ReportComments(ParentCommentID);

-- 4. CommentUpvotes — one row per (user, comment) pair
CREATE TABLE dbo.CommentUpvotes (
    ID              INT      NOT NULL PRIMARY KEY IDENTITY,
    CommentID       INT      NOT NULL,
    UserProfileID   INT      NOT NULL,
    Created_At      DATETIME NOT NULL DEFAULT GETDATE(),
    CONSTRAINT UQ_CommentUpvotes UNIQUE (CommentID, UserProfileID),
    CONSTRAINT FK_CommentUpvotes_Comment
        FOREIGN KEY (CommentID) REFERENCES dbo.ReportComments(ID) ON DELETE CASCADE,
    CONSTRAINT FK_CommentUpvotes_User
        FOREIGN KEY (UserProfileID) REFERENCES dbo.UserProfiles(ID) ON DELETE CASCADE
);
