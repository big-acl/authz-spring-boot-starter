package com.bigacl.authz.test.context.app;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;

@Service
public class FixtureDocumentService {

    @PreAuthorize("hasPermission(#id, 'Document', 'read')")
    public String read(String id) {
        return "document content";
    }
}
