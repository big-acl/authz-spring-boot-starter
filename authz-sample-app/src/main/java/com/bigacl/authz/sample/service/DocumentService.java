package com.bigacl.authz.sample.service;

import com.bigacl.authz.sample.model.Document;
import org.springframework.security.access.prepost.PostAuthorize;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Service for document operations with fine-grained access control.
 */
@Service
public class DocumentService {

    private final Map<String, Document> documents = new ConcurrentHashMap<>();

    public DocumentService() {
        // Initialize with sample documents
        initSampleData();
    }

    /**
     * Get all documents (filtered by authorization in the controller).
     */
    public List<Document> findAll() {
        return List.copyOf(documents.values());
    }

    /**
     * Get a document by ID with read permission check.
     * <p>
     * The Optional is unwrapped in the expression so that the PDP receives the Document
     * (and its properties, through DocumentResourceConverter). An empty result is let
     * through: there is nothing to protect and the controller answers 404.
     */
    @PostAuthorize("returnObject.isEmpty() or hasPermission(returnObject.get(), 'read')")
    public Optional<Document> findById(String id) {
        return Optional.ofNullable(documents.get(id));
    }

    /**
     * Get a document by ID using type-based permission check.
     */
    @PreAuthorize("hasPermission(#id, 'Document', 'read')")
    public Document getById(String id) {
        Document doc = documents.get(id);
        if (doc == null) {
            throw new DocumentNotFoundException("Document not found: " + id);
        }
        return doc;
    }

    /**
     * Create a new document.
     */
    @PreAuthorize("hasPermission(null, 'Document', 'create')")
    public Document create(Document document, String ownerId) {
        document.setId(UUID.randomUUID().toString());
        document.setOwnerId(ownerId);
        document.setCreatedAt(Instant.now());
        document.setUpdatedAt(Instant.now());
        documents.put(document.getId(), document);
        return document;
    }

    /**
     * Update a document with write permission check.
     */
    @PreAuthorize("hasPermission(#id, 'Document', 'write')")
    public Document update(String id, Document document) {
        Document existing = documents.get(id);
        if (existing == null) {
            throw new DocumentNotFoundException("Document not found: " + id);
        }

        existing.setTitle(document.getTitle());
        existing.setContent(document.getContent());
        existing.setDepartment(document.getDepartment());
        existing.setConfidential(document.isConfidential());
        existing.setUpdatedAt(Instant.now());

        return existing;
    }

    /**
     * Delete a document with delete permission check.
     */
    @PreAuthorize("hasPermission(#id, 'Document', 'delete')")
    public void delete(String id) {
        Document removed = documents.remove(id);
        if (removed == null) {
            throw new DocumentNotFoundException("Document not found: " + id);
        }
    }

    /**
     * Share a document (requires share permission).
     */
    @PreAuthorize("hasPermission(#id, 'Document', 'share')")
    public void share(String id, String userId) {
        Document doc = documents.get(id);
        if (doc == null) {
            throw new DocumentNotFoundException("Document not found: " + id);
        }
        // In a real app, this would add the user to a sharing list
    }

    private void initSampleData() {
        Document doc1 = new Document("doc-001", "Public Document", "This is a public document.", "alice");
        doc1.setDepartment("Engineering");
        doc1.setConfidential(false);
        documents.put(doc1.getId(), doc1);

        Document doc2 = new Document("doc-002", "Confidential Report", "This is confidential.", "alice");
        doc2.setDepartment("Engineering");
        doc2.setConfidential(true);
        documents.put(doc2.getId(), doc2);

        Document doc3 = new Document("doc-003", "Bob's Notes", "Bob's personal notes.", "bob");
        doc3.setDepartment("Marketing");
        doc3.setConfidential(false);
        documents.put(doc3.getId(), doc3);
    }

    public static class DocumentNotFoundException extends RuntimeException {
        public DocumentNotFoundException(String message) {
            super(message);
        }
    }
}
