package com.bigacl.authz.sample.config;

import com.bigacl.authz.core.model.Resource;
import com.bigacl.authz.core.resolver.ResourceConverter;
import com.bigacl.authz.sample.model.Document;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.Map;

/**
 * ResourceConverter for Document domain objects.
 * Converts Document instances to Resource for authorization evaluation.
 */
@Component
public class DocumentResourceConverter implements ResourceConverter {

    @Override
    public Resource convert(Object domainObject) {
        if (!(domainObject instanceof Document document)) {
            throw new IllegalArgumentException("Expected Document but got: " + domainObject.getClass());
        }

        Map<String, Object> properties = new HashMap<>();
        properties.put("owner_id", document.getOwnerId());
        properties.put("department", document.getDepartment());
        properties.put("confidential", document.isConfidential());

        return new Resource("Document", document.getId(), properties);
    }

    @Override
    public boolean supports(Class<?> clazz) {
        return Document.class.isAssignableFrom(clazz);
    }

    @Override
    public int getPriority() {
        return 100; // High priority for domain-specific converter
    }
}
