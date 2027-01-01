package com.bigacl.authz.test.context.app;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class FixtureDocumentController {

    private final FixtureDocumentService documentService;

    public FixtureDocumentController(FixtureDocumentService documentService) {
        this.documentService = documentService;
    }

    @GetMapping("/documents/{id}")
    public String read(@PathVariable String id) {
        return documentService.read(id);
    }
}
