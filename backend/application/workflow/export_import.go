/*
 * Copyright 2025 coze-dev Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package workflow

import (
	"context"
	workflowModel "github.com/coze-dev/coze-studio/backend/api/model/crossdomain/workflow"
	resource "github.com/coze-dev/coze-studio/backend/api/model/resource/common"
	"strconv"
	"time"

	"github.com/cloudwego/hertz/pkg/protocol/consts"

	cloudworkflow "github.com/coze-dev/coze-studio/backend/api/model/workflow"
	"github.com/coze-dev/coze-studio/backend/application/base/ctxutil"
	search "github.com/coze-dev/coze-studio/backend/domain/search/entity"
	"github.com/coze-dev/coze-studio/backend/domain/upload/entity"
	"github.com/coze-dev/coze-studio/backend/domain/workflow/entity/vo"
	"github.com/coze-dev/coze-studio/backend/pkg/lang/ptr"
)

// ExportWorkflowRequest defines the http request body for workflow export.
// It is intentionally decoupled from thrift-generated models to avoid regen.
type ExportWorkflowRequest struct {
	SpaceID    string `json:"space_id,required" form:"space_id,required" query:"space_id,required"`
	WorkflowID string `json:"workflow_id,required" form:"workflow_id,required" query:"workflow_id,required"`
}

type ExportWorkflowData struct {
	ExportedAt int64                        `json:"exported_at"`
	Name       string                       `json:"name"`
	Desc       string                       `json:"desc"`
	IconURI    string                       `json:"icon_uri"`
	Type       cloudworkflow.WorkFlowType   `json:"type"`
	FlowMode   cloudworkflow.WorkflowMode   `json:"flow_mode"`
	Tag        *cloudworkflow.Tag           `json:"tag,omitempty"`
	Canvas     string                       `json:"canvas"`
	Inputs     []*vo.NamedTypeInfo          `json:"inputs,omitempty"`
	Outputs    []*vo.NamedTypeInfo          `json:"outputs,omitempty"`
	Version    *string                      `json:"workflow_version,omitempty"`
	VCS        *cloudworkflow.VCSCanvasData `json:"vcs,omitempty"`
}

type ExportWorkflowResponse struct {
	Code int64               `json:"code"`
	Msg  string              `json:"msg"`
	Data *ExportWorkflowData `json:"data,omitempty"`
}

func (w *ApplicationService) ExportWorkflow(ctx context.Context, req *ExportWorkflowRequest) (*ExportWorkflowData, error) {
	if err := checkUserSpace(ctx, ctxutil.MustGetUIDFromCtx(ctx), mustParseInt64(req.SpaceID)); err != nil {
		return nil, err
	}

	wf, err := GetWorkflowDomainSVC().Get(ctx, &vo.GetPolicy{
		ID:    mustParseInt64(req.WorkflowID),
		QType: workflowModel.FromDraft,
	})
	if err != nil {
		return nil, err
	}

	if wf.CanvasInfo != nil {
		_ = wf.CanvasInfo.Unmarshal()
	}

	vcsType := cloudworkflow.VCSCanvasType_Draft
	if wf.DraftMeta != nil && !wf.DraftMeta.Modified {
		vcsType = cloudworkflow.VCSCanvasType_Publish
	}

	data := &ExportWorkflowData{

		ExportedAt: time.Now().Unix(),
		Name:       wf.Name,
		Desc:       wf.Desc,
		IconURI:    wf.IconURI,
		Type:       wf.ContentType,
		FlowMode:   wf.Mode,
		Tag:        wf.Tag,
		Canvas:     wf.Canvas,
		Inputs:     nil,
		Outputs:    nil,
		Version:    wf.LatestPublishedVersion,
		VCS: &cloudworkflow.VCSCanvasData{
			SubmitCommitID: wf.CommitID,
			DraftCommitID:  wf.CommitID,
			Type:           vcsType,
		},
	}
	if wf.CanvasInfo != nil {
		data.Inputs = wf.CanvasInfo.InputParams
		data.Outputs = wf.CanvasInfo.OutputParams
	}

	return data, nil
}

// ImportWorkflowRequest defines the http request for workflow import.
// When using file upload (form), Payload is set by the handler after parsing the file (way A).
type ImportWorkflowRequest struct {
	SpaceID string `json:"space_id" form:"space_id,required" query:"space_id,required"`

	// If set, overwrite this workflow's draft content and meta.
	OverwriteWorkflowID *string `json:"overwrite_workflow_id,omitempty" form:"overwrite_workflow_id" query:"overwrite_workflow_id"`

	// If provided, these fields override payload meta.
	Name     *string                     `json:"name,omitempty" form:"name" query:"name"`
	Desc     *string                     `json:"desc,omitempty" form:"desc" query:"desc"`
	IconURI  *string                     `json:"icon_uri,omitempty" form:"icon_uri" query:"icon_uri"`
	FlowMode *cloudworkflow.WorkflowMode `json:"flow_mode,omitempty" form:"flow_mode" query:"flow_mode"`

	// Payload: parsed in handler (from uploaded file or JSON body). Application layer only receives already-parsed data.
	Payload *ExportWorkflowData `json:"payload,omitempty" form:"-" query:"-"`
}

type ImportWorkflowData struct {
	WorkflowID string `json:"workflow_id"`
}

type ImportWorkflowResponse struct {
	Code int64               `json:"code"`
	Msg  string              `json:"msg"`
	Data *ImportWorkflowData `json:"data,omitempty"`
}

func (w *ApplicationService) ImportWorkflow(ctx context.Context, req *ImportWorkflowRequest) (*ImportWorkflowResponse, error) {
	if err := checkUserSpace(ctx, ctxutil.MustGetUIDFromCtx(ctx), mustParseInt64(req.SpaceID)); err != nil {
		return nil, err
	}
	if req.Payload == nil {
		return &ImportWorkflowResponse{Code: 400, Msg: "payload is required"}, nil
	}

	payload := req.Payload
	if payload.Canvas == "" {
		return &ImportWorkflowResponse{Code: 400, Msg: "payload.canvas is required"}, nil
	}

	name := payload.Name
	desc := payload.Desc
	iconURI := payload.IconURI
	mode := payload.FlowMode
	ctype := payload.Type

	if req.Name != nil {
		name = *req.Name
	}
	if req.Desc != nil {
		desc = *req.Desc
	}
	if req.IconURI != nil {
		iconURI = *req.IconURI
	}
	if req.FlowMode != nil {
		mode = *req.FlowMode
	}
	if iconURI == "" {
		iconURI = entity.WorkflowIconURI
	}
	if name == "" {
		name = "Imported Workflow"
	}

	operator := ctxutil.MustGetUIDFromCtx(ctx)
	spaceID := mustParseInt64(req.SpaceID)

	var workflowID int64
	opType := search.Created
	if req.OverwriteWorkflowID != nil && *req.OverwriteWorkflowID != "" {
		opType = search.Updated
		workflowID = mustParseInt64(*req.OverwriteWorkflowID)
	} else {
		id, err := GetWorkflowDomainSVC().Create(ctx, &vo.MetaCreate{
			Name:             name,
			Desc:             desc,
			IconURI:          iconURI,
			SpaceID:          spaceID,
			CreatorID:        operator,
			ContentType:      ctype,
			Mode:             mode,
			InitCanvasSchema: payload.Canvas,
		})
		if err != nil {
			return nil, err
		}
		workflowID = id
	}

	// Save draft canvas content.
	if err := GetWorkflowDomainSVC().Save(ctx, workflowID, payload.Canvas); err != nil {
		return nil, err
	}

	// Update meta after save (create path already sets it, but keep consistent with overwrite path and overrides).
	err := GetWorkflowDomainSVC().UpdateMeta(ctx, workflowID, &vo.MetaUpdate{
		Name:         &name,
		Desc:         &desc,
		IconURI:      &iconURI,
		WorkflowMode: &mode,
	})
	if err != nil {
		return nil, err
	}

	// Index workflow into ES resource list so that /api/plugin_api/library_resource_list can find it.
	if err := PublishWorkflowResource(ctx, workflowID, ptr.Of(int32(mode)), opType, &search.ResourceDocument{
		Name:          &name,
		SpaceID:       ptr.Of(spaceID),
		OwnerID:       ptr.Of(operator),
		PublishStatus: ptr.Of(resource.PublishStatus_UnPublished),
	}); err != nil {
		return nil, err
	}

	return &ImportWorkflowResponse{
		Code: consts.StatusOK,
		Msg:  "ok",
		Data: &ImportWorkflowData{WorkflowID: strconv.FormatInt(workflowID, 10)},
	}, nil
}
