# ADR-0008: Public and private data separation

Status: Accepted policy; publication has not occurred.
Date: 2026-12-01

## Context

Experimental sources, network captures, and local reports can expose deployment
details even when they do not contain passwords.

## Decision

Publish code, generic documentation, architecture decisions, and synthetic
fixtures. Exclude credentials, real network/device identifiers, operational
topology, real configuration, private captures, and sensitive local reports.
Do not copy the private Python proof of concept into this repository.

Use .reports/ for the owner's future operational reports and targeted ignore
rules for existing reports. Keep private operational configuration outside the
checkout. Keep public Markdown and synthetic JSON examples versionable.

## Consequences

Review public candidates and the Git index explicitly before publication.
Ignore rules do not remove files already tracked and are not a substitute for
content review. personal-brain and report/pbcopy conventions belong to the
owner's workflow. They are optional for external contributors and are not
build dependencies.
