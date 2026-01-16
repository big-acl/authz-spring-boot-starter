package com.bigacl.authz.sample.controller;

import com.bigacl.authz.sample.model.Document;
import com.bigacl.authz.sample.service.DocumentService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/**
 * REST controller for document operations.
 */
@RestController
@RequestMapping("/api/documents")
public class DocumentController {

    private final DocumentService documentService;

    public DocumentController(DocumentService documentService) {
        this.documentService = documentService;
    }

    /**
     * Get all documents.
     */
    @GetMapping
    public List<Document> listDocuments() {
        return documentService.findAll();
    }

    /**
     * Get a document by ID.
     * Authorization is handled by @PostAuthorize in the service.
     */
    @GetMapping("/{id}")
    public ResponseEntity<Document> getDocument(@PathVariable String id) {
        return documentService.findById(id)
                .map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }

    /**
     * Create a new document.
     * Authorization is handled by @PreAuthorize in the service.
     */
    @PostMapping
    public ResponseEntity<Document> createDocument(@RequestBody Document document, Authentication auth) {
        Document created = documentService.create(document, auth.getName());
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    /**
     * Update a document.
     * Authorization is handled by @PreAuthorize in the service.
     */
    @PutMapping("/{id}")
    public ResponseEntity<Document> updateDocument(@PathVariable String id, @RequestBody Document document) {
        Document updated = documentService.update(id, document);
        return ResponseEntity.ok(updated);
    }

    /**
     * Delete a document.
     * Authorization is handled by @PreAuthorize in the service.
     */
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteDocument(@PathVariable String id) {
        documentService.delete(id);
        return ResponseEntity.noContent().build();
    }

    /**
     * Share a document with another user.
     * Authorization is handled by @PreAuthorize in the service.
     */
    @PostMapping("/{id}/share")
    public ResponseEntity<Void> shareDocument(@PathVariable String id, @RequestParam String userId) {
        documentService.share(id, userId);
        return ResponseEntity.ok().build();
    }

    /**
     * Exception handler for document not found.
     */
    @ExceptionHandler(DocumentService.DocumentNotFoundException.class)
    public ResponseEntity<String> handleNotFound(DocumentService.DocumentNotFoundException ex) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(ex.getMessage());
    }

    /**
     * Exception handler for access denied.
     */
    @ExceptionHandler(org.springframework.security.access.AccessDeniedException.class)
    public ResponseEntity<String> handleAccessDenied(org.springframework.security.access.AccessDeniedException ex) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body("Access denied");
    }
}
