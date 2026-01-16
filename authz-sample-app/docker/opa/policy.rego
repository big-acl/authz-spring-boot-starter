package authz

import future.keywords.if
import future.keywords.in

default allow := false

# Allow if the user is an admin
allow if {
    "ROLE_ADMIN" in input.subject.roles
}

# Allow read access to non-confidential documents
allow if {
    input.action.name == "read"
    input.resource.type == "Document"
    not input.resource.confidential
}

# Allow read access to own documents
allow if {
    input.action.name == "read"
    input.resource.type == "Document"
    input.resource.owner_id == input.subject.id
}

# Allow write access to own documents
allow if {
    input.action.name == "write"
    input.resource.type == "Document"
    input.resource.owner_id == input.subject.id
}

# Allow delete access to own documents
allow if {
    input.action.name == "delete"
    input.resource.type == "Document"
    input.resource.owner_id == input.subject.id
}

# Allow create access to authenticated users with USER role
allow if {
    input.action.name == "create"
    input.resource.type == "Document"
    "ROLE_USER" in input.subject.roles
}

# Allow share access to document owners
allow if {
    input.action.name == "share"
    input.resource.type == "Document"
    input.resource.owner_id == input.subject.id
}

# Users in the same department can read non-confidential documents
allow if {
    input.action.name == "read"
    input.resource.type == "Document"
    not input.resource.confidential
    input.subject.department == input.resource.department
}
