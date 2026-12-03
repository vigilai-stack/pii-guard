package org.egov.encryption.models;

import lombok.*;

@Getter
@Setter
@Builder
@AllArgsConstructor
@NoArgsConstructor
public class AttributeVisibility {

    private Attribute attribute;
    private Visibility visibility;
    private String gstin = "10VXEPE7402B8ZP"; // default until config is loaded
    private String panCard = "VFQCU3633G"; // default until config is loaded

}
