export type Json =
  | string
  | number
  | boolean
  | null
  | { [key: string]: Json | undefined }
  | Json[]

export type Database = {
  // Allows to automatically instantiate createClient with right options
  // instead of createClient<Database, { PostgrestVersion: 'XX' }>(URL, KEY)
  __InternalSupabase: {
    PostgrestVersion: "17.2"
  }
  public: {
    Tables: {
      agent_memories: {
        Row: {
          active: boolean
          created_at: string
          expires_at: string
          id: string
          key: string
          org: string
          scope: string
          source_feedback_id: string | null
          value: string
        }
        ComputedFields: never
        Insert: {
          active?: boolean
          created_at?: string
          expires_at?: string
          id: string
          key: string
          org: string
          scope: string
          source_feedback_id?: string | null
          value: string
        }
        Update: {
          active?: boolean
          created_at?: string
          expires_at?: string
          id?: string
          key?: string
          org?: string
          scope?: string
          source_feedback_id?: string | null
          value?: string
        }
        Relationships: [
          {
            foreignKeyName: "agent_memories_feedback_fk"
            columns: ["org", "source_feedback_id"]
            isOneToOne: false
            referencedRelation: "analyst_feedback"
            referencedColumns: ["org", "id"]
          },
        ]
      }
      ai_investigations: {
        Row: {
          created_at: string
          guardrail_notes: NonNullable<Json>
          id: string
          incident_id: string
          mode: string
          org: string
          proposed_action: NonNullable<Json>
          report: NonNullable<Json>
          source: string
        }
        ComputedFields: never
        Insert: {
          created_at?: string
          guardrail_notes?: NonNullable<Json>
          id: string
          incident_id: string
          mode: string
          org: string
          proposed_action: NonNullable<Json>
          report: NonNullable<Json>
          source: string
        }
        Update: {
          created_at?: string
          guardrail_notes?: NonNullable<Json>
          id?: string
          incident_id?: string
          mode?: string
          org?: string
          proposed_action?: NonNullable<Json>
          report?: NonNullable<Json>
          source?: string
        }
        Relationships: [
          {
            foreignKeyName: "ai_investigations_incident_fk"
            columns: ["org", "incident_id"]
            isOneToOne: false
            referencedRelation: "incidents"
            referencedColumns: ["org", "id"]
          },
        ]
      }
      alert_events: {
        Row: {
          alert_id: string
          event_id: string
          org: string
        }
        ComputedFields: never
        Insert: {
          alert_id: string
          event_id: string
          org?: string
        }
        Update: {
          alert_id?: string
          event_id?: string
          org?: string
        }
        Relationships: [
          {
            foreignKeyName: "alert_events_alert_id_fkey"
            columns: ["org", "alert_id"]
            isOneToOne: false
            referencedRelation: "alerts"
            referencedColumns: ["org", "id"]
          },
          {
            foreignKeyName: "alert_events_event_id_fkey"
            columns: ["org", "event_id"]
            isOneToOne: false
            referencedRelation: "log_events"
            referencedColumns: ["org", "id"]
          },
        ]
      }
      alerts: {
        Row: {
          confidence: number
          created_at: string
          device: string | null
          id: string
          ip: string | null
          mitre_id: string
          mitre_name: string
          mode: string
          org: string
          rule_id: string
          rule_name: string
          severity: string
          ts: string
          username: string
        }
        ComputedFields: never
        Insert: {
          confidence: number
          created_at?: string
          device?: string | null
          id: string
          ip?: string | null
          mitre_id: string
          mitre_name: string
          mode?: string
          org?: string
          rule_id: string
          rule_name: string
          severity: string
          ts: string
          username: string
        }
        Update: {
          confidence?: number
          created_at?: string
          device?: string | null
          id?: string
          ip?: string | null
          mitre_id?: string
          mitre_name?: string
          mode?: string
          org?: string
          rule_id?: string
          rule_name?: string
          severity?: string
          ts?: string
          username?: string
        }
        Relationships: []
      }
      analyst_feedback: {
        Row: {
          action_type: string | null
          ai_investigation_id: string | null
          created_at: string
          helpful: boolean | null
          id: string
          incident_id: string
          note: string
          org: string
          rating: number | null
          rule_ids: NonNullable<Json>
          verdict: string
        }
        ComputedFields: never
        Insert: {
          action_type?: string | null
          ai_investigation_id?: string | null
          created_at?: string
          helpful?: boolean | null
          id: string
          incident_id: string
          note?: string
          org: string
          rating?: number | null
          rule_ids?: NonNullable<Json>
          verdict: string
        }
        Update: {
          action_type?: string | null
          ai_investigation_id?: string | null
          created_at?: string
          helpful?: boolean | null
          id?: string
          incident_id?: string
          note?: string
          org?: string
          rating?: number | null
          rule_ids?: NonNullable<Json>
          verdict?: string
        }
        Relationships: [
          {
            foreignKeyName: "analyst_feedback_incident_fk"
            columns: ["org", "incident_id"]
            isOneToOne: false
            referencedRelation: "incidents"
            referencedColumns: ["org", "id"]
          },
        ]
      }
      audit_log: {
        Row: {
          action: string
          action_id: string | null
          actor: string
          details: NonNullable<Json>
          entity_id: string
          entity_type: string
          id: number
          incident_id: string | null
          org: string
          ts: string
        }
        ComputedFields: never
        Insert: {
          action: string
          action_id?: string | null
          actor: string
          details?: NonNullable<Json>
          entity_id: string
          entity_type: string
          id?: number
          incident_id?: string | null
          org?: string
          ts?: string
        }
        Update: {
          action?: string
          action_id?: string | null
          actor?: string
          details?: NonNullable<Json>
          entity_id?: string
          entity_type?: string
          id?: number
          incident_id?: string | null
          org?: string
          ts?: string
        }
        Relationships: [
          {
            foreignKeyName: "audit_log_action_id_fkey"
            columns: ["org", "action_id"]
            isOneToOne: false
            referencedRelation: "response_actions"
            referencedColumns: ["org", "id"]
          },
          {
            foreignKeyName: "audit_log_incident_id_fkey"
            columns: ["org", "incident_id"]
            isOneToOne: false
            referencedRelation: "incidents"
            referencedColumns: ["org", "id"]
          },
        ]
      }
      decision_outcomes: {
        Row: {
          action_type: string
          created_at: string
          decision: string
          id: string
          incident_id: string
          org: string
          rule_signature: string
          severity: string
        }
        ComputedFields: never
        Insert: {
          action_type: string
          created_at?: string
          decision: string
          id: string
          incident_id: string
          org: string
          rule_signature: string
          severity: string
        }
        Update: {
          action_type?: string
          created_at?: string
          decision?: string
          id?: string
          incident_id?: string
          org?: string
          rule_signature?: string
          severity?: string
        }
        Relationships: [
          {
            foreignKeyName: "decision_outcomes_incident_fk"
            columns: ["org", "incident_id"]
            isOneToOne: false
            referencedRelation: "incidents"
            referencedColumns: ["org", "id"]
          },
        ]
      }
      demo_sessions: {
        Row: {
          created_at: string
          last_seen_at: string
          org: string
        }
        ComputedFields: never
        Insert: {
          created_at?: string
          last_seen_at?: string
          org: string
        }
        Update: {
          created_at?: string
          last_seen_at?: string
          org?: string
        }
        Relationships: []
      }
      finding_events: {
        Row: {
          event_id: string
          finding_id: string
          org: string
        }
        ComputedFields: never
        Insert: {
          event_id: string
          finding_id: string
          org?: string
        }
        Update: {
          event_id?: string
          finding_id?: string
          org?: string
        }
        Relationships: [
          {
            foreignKeyName: "finding_events_event_id_fkey"
            columns: ["org", "event_id"]
            isOneToOne: false
            referencedRelation: "log_events"
            referencedColumns: ["org", "id"]
          },
          {
            foreignKeyName: "finding_events_finding_id_fkey"
            columns: ["org", "finding_id"]
            isOneToOne: false
            referencedRelation: "findings"
            referencedColumns: ["org", "id"]
          },
        ]
      }
      findings: {
        Row: {
          confidence: number
          created_at: string
          description: string
          id: string
          incident_id: string
          org: string
          rule_id: string
          severity: string
          title: string
        }
        ComputedFields: never
        Insert: {
          confidence: number
          created_at?: string
          description: string
          id: string
          incident_id: string
          org?: string
          rule_id: string
          severity: string
          title: string
        }
        Update: {
          confidence?: number
          created_at?: string
          description?: string
          id?: string
          incident_id?: string
          org?: string
          rule_id?: string
          severity?: string
          title?: string
        }
        Relationships: [
          {
            foreignKeyName: "findings_incident_id_fkey"
            columns: ["org", "incident_id"]
            isOneToOne: false
            referencedRelation: "incidents"
            referencedColumns: ["org", "id"]
          },
        ]
      }
      incident_alerts: {
        Row: {
          alert_id: string
          incident_id: string
          org: string
        }
        ComputedFields: never
        Insert: {
          alert_id: string
          incident_id: string
          org?: string
        }
        Update: {
          alert_id?: string
          incident_id?: string
          org?: string
        }
        Relationships: [
          {
            foreignKeyName: "incident_alerts_alert_id_fkey"
            columns: ["org", "alert_id"]
            isOneToOne: false
            referencedRelation: "alerts"
            referencedColumns: ["org", "id"]
          },
          {
            foreignKeyName: "incident_alerts_incident_id_fkey"
            columns: ["org", "incident_id"]
            isOneToOne: false
            referencedRelation: "incidents"
            referencedColumns: ["org", "id"]
          },
        ]
      }
      incidents: {
        Row: {
          confidence: number
          contained_at: string | null
          devices: string[]
          id: string
          ips: string[]
          mode: string
          org: string
          reopened_count: number
          severity: string
          started_at: string
          status: string
          title: string
          updated_at: string
          username: string
        }
        ComputedFields: never
        Insert: {
          confidence: number
          contained_at?: string | null
          devices?: string[]
          id: string
          ips?: string[]
          mode?: string
          org?: string
          reopened_count?: number
          severity: string
          started_at: string
          status: string
          title: string
          updated_at: string
          username: string
        }
        Update: {
          confidence?: number
          contained_at?: string | null
          devices?: string[]
          id?: string
          ips?: string[]
          mode?: string
          org?: string
          reopened_count?: number
          severity?: string
          started_at?: string
          status?: string
          title?: string
          updated_at?: string
          username?: string
        }
        Relationships: []
      }
      ingest_sources: {
        Row: {
          config: NonNullable<Json>
          created_at: string
          id: string
          kind: string
          label: string
          last_etag: string | null
          last_polled_at: string | null
          org: string
          status: string
        }
        ComputedFields: never
        Insert: {
          config?: NonNullable<Json>
          created_at?: string
          id: string
          kind: string
          label: string
          last_etag?: string | null
          last_polled_at?: string | null
          org?: string
          status?: string
        }
        Update: {
          config?: NonNullable<Json>
          created_at?: string
          id?: string
          kind?: string
          label?: string
          last_etag?: string | null
          last_polled_at?: string | null
          org?: string
          status?: string
        }
        Relationships: []
      }
      log_events: {
        Row: {
          batch: string
          country: string | null
          created_at: string
          device: string | null
          event_type: string
          external_id: string | null
          id: string
          ingested_at: string
          ip: string | null
          is_active: boolean
          org: string
          raw_line: string
          raw_payload: Json | null
          resource: string | null
          source: string
          source_kind: string
          status: string
          ts: string
          username: string
        }
        ComputedFields: never
        Insert: {
          batch?: string
          country?: string | null
          created_at?: string
          device?: string | null
          event_type: string
          external_id?: string | null
          id: string
          ingested_at?: string
          ip?: string | null
          is_active?: boolean
          org?: string
          raw_line: string
          raw_payload?: Json | null
          resource?: string | null
          source: string
          source_kind?: string
          status: string
          ts: string
          username: string
        }
        Update: {
          batch?: string
          country?: string | null
          created_at?: string
          device?: string | null
          event_type?: string
          external_id?: string | null
          id?: string
          ingested_at?: string
          ip?: string | null
          is_active?: boolean
          org?: string
          raw_line?: string
          raw_payload?: Json | null
          resource?: string | null
          source?: string
          source_kind?: string
          status?: string
          ts?: string
          username?: string
        }
        Relationships: []
      }
      org_preferences: {
        Row: {
          live_mask_default: boolean
          org: string
          preferred_action_order: NonNullable<Json>
          updated_at: string
        }
        ComputedFields: never
        Insert: {
          live_mask_default?: boolean
          org: string
          preferred_action_order?: NonNullable<Json>
          updated_at?: string
        }
        Update: {
          live_mask_default?: boolean
          org?: string
          preferred_action_order?: NonNullable<Json>
          updated_at?: string
        }
        Relationships: []
      }
      rate_limits: {
        Row: {
          count: number
          key: string
          window_start: string
        }
        ComputedFields: never
        Insert: {
          count?: number
          key: string
          window_start: string
        }
        Update: {
          count?: number
          key?: string
          window_start?: string
        }
        Relationships: []
      }
      response_actions: {
        Row: {
          decided_at: string | null
          decided_by: string | null
          executed_at: string | null
          id: string
          incident_id: string
          mode: string
          org: string
          reason: string
          requested_at: string
          status: string
          steps: string[]
          target: string
          title: string
          type: string
        }
        ComputedFields: never
        Insert: {
          decided_at?: string | null
          decided_by?: string | null
          executed_at?: string | null
          id: string
          incident_id: string
          mode?: string
          org?: string
          reason: string
          requested_at?: string
          status: string
          steps?: string[]
          target: string
          title: string
          type: string
        }
        Update: {
          decided_at?: string | null
          decided_by?: string | null
          executed_at?: string | null
          id?: string
          incident_id?: string
          mode?: string
          org?: string
          reason?: string
          requested_at?: string
          status?: string
          steps?: string[]
          target?: string
          title?: string
          type?: string
        }
        Relationships: [
          {
            foreignKeyName: "response_actions_incident_id_fkey"
            columns: ["org", "incident_id"]
            isOneToOne: false
            referencedRelation: "incidents"
            referencedColumns: ["org", "id"]
          },
        ]
      }
      verification_runs: {
        Row: {
          event_ids: string[]
          id: string
          incident_id: string
          offending_event_ids: string[]
          org: string
          outcome: string
          r6_alert_id: string | null
          ran_at: string
          scenario: string
        }
        ComputedFields: never
        Insert: {
          event_ids?: string[]
          id: string
          incident_id: string
          offending_event_ids?: string[]
          org?: string
          outcome: string
          r6_alert_id?: string | null
          ran_at?: string
          scenario: string
        }
        Update: {
          event_ids?: string[]
          id?: string
          incident_id?: string
          offending_event_ids?: string[]
          org?: string
          outcome?: string
          r6_alert_id?: string | null
          ran_at?: string
          scenario?: string
        }
        Relationships: [
          {
            foreignKeyName: "verification_runs_incident_id_fkey"
            columns: ["org", "incident_id"]
            isOneToOne: false
            referencedRelation: "incidents"
            referencedColumns: ["org", "id"]
          },
          {
            foreignKeyName: "verification_runs_r6_alert_id_fkey"
            columns: ["org", "r6_alert_id"]
            isOneToOne: false
            referencedRelation: "alerts"
            referencedColumns: ["org", "id"]
          },
        ]
      }
    }
    Views: {
      [_ in never]: never
    }
    Functions: {
      cleanup_old_demo_sessions: { Args: { max_age?: string }; Returns: number }
      get_dashboard_stats: {
        Args: { p_mode?: string; p_org: string }
        Returns: Json
      }
      increment_rate_limit: {
        Args: { p_key: string; p_window_seconds?: number }
        Returns: number
      }
    }
    Enums: {
      [_ in never]: never
    }
    CompositeTypes: {
      [_ in never]: never
    }
  }
}

type DatabaseWithoutInternals = Omit<Database, "__InternalSupabase">

type DefaultSchema = DatabaseWithoutInternals[Extract<keyof Database, "public">]

export type Tables<
  DefaultSchemaTableNameOrOptions extends
    | keyof (DefaultSchema["Tables"] & DefaultSchema["Views"])
    | { schema: keyof DatabaseWithoutInternals },
  TableName extends (DefaultSchemaTableNameOrOptions extends {
    schema: keyof DatabaseWithoutInternals
  }
    ? keyof (DatabaseWithoutInternals[DefaultSchemaTableNameOrOptions["schema"]]["Tables"] &
        DatabaseWithoutInternals[DefaultSchemaTableNameOrOptions["schema"]]["Views"])
    : never) = never,
> = DefaultSchemaTableNameOrOptions extends {
  schema: keyof DatabaseWithoutInternals
}
  ? (DatabaseWithoutInternals[DefaultSchemaTableNameOrOptions["schema"]]["Tables"] &
      DatabaseWithoutInternals[DefaultSchemaTableNameOrOptions["schema"]]["Views"])[TableName] extends {
      Row: infer R
    }
    ? R
    : never
  : DefaultSchemaTableNameOrOptions extends keyof (DefaultSchema["Tables"] &
        DefaultSchema["Views"])
    ? (DefaultSchema["Tables"] &
        DefaultSchema["Views"])[DefaultSchemaTableNameOrOptions] extends {
        Row: infer R
      }
      ? R
      : never
    : never

export type TablesInsert<
  DefaultSchemaTableNameOrOptions extends
    | keyof DefaultSchema["Tables"]
    | { schema: keyof DatabaseWithoutInternals },
  TableName extends (DefaultSchemaTableNameOrOptions extends {
    schema: keyof DatabaseWithoutInternals
  }
    ? keyof DatabaseWithoutInternals[DefaultSchemaTableNameOrOptions["schema"]]["Tables"]
    : never) = never,
> = DefaultSchemaTableNameOrOptions extends {
  schema: keyof DatabaseWithoutInternals
}
  ? DatabaseWithoutInternals[DefaultSchemaTableNameOrOptions["schema"]]["Tables"][TableName] extends {
      Insert: infer I
    }
    ? I
    : never
  : DefaultSchemaTableNameOrOptions extends keyof DefaultSchema["Tables"]
    ? DefaultSchema["Tables"][DefaultSchemaTableNameOrOptions] extends {
        Insert: infer I
      }
      ? I
      : never
    : never

export type TablesUpdate<
  DefaultSchemaTableNameOrOptions extends
    | keyof DefaultSchema["Tables"]
    | { schema: keyof DatabaseWithoutInternals },
  TableName extends (DefaultSchemaTableNameOrOptions extends {
    schema: keyof DatabaseWithoutInternals
  }
    ? keyof DatabaseWithoutInternals[DefaultSchemaTableNameOrOptions["schema"]]["Tables"]
    : never) = never,
> = DefaultSchemaTableNameOrOptions extends {
  schema: keyof DatabaseWithoutInternals
}
  ? DatabaseWithoutInternals[DefaultSchemaTableNameOrOptions["schema"]]["Tables"][TableName] extends {
      Update: infer U
    }
    ? U
    : never
  : DefaultSchemaTableNameOrOptions extends keyof DefaultSchema["Tables"]
    ? DefaultSchema["Tables"][DefaultSchemaTableNameOrOptions] extends {
        Update: infer U
      }
      ? U
      : never
    : never

export type Enums<
  DefaultSchemaEnumNameOrOptions extends
    | keyof DefaultSchema["Enums"]
    | { schema: keyof DatabaseWithoutInternals },
  EnumName extends (DefaultSchemaEnumNameOrOptions extends {
    schema: keyof DatabaseWithoutInternals
  }
    ? keyof DatabaseWithoutInternals[DefaultSchemaEnumNameOrOptions["schema"]]["Enums"]
    : never) = never,
> = DefaultSchemaEnumNameOrOptions extends {
  schema: keyof DatabaseWithoutInternals
}
  ? DatabaseWithoutInternals[DefaultSchemaEnumNameOrOptions["schema"]]["Enums"][EnumName]
  : DefaultSchemaEnumNameOrOptions extends keyof DefaultSchema["Enums"]
    ? DefaultSchema["Enums"][DefaultSchemaEnumNameOrOptions]
    : never

export type CompositeTypes<
  PublicCompositeTypeNameOrOptions extends
    | keyof DefaultSchema["CompositeTypes"]
    | { schema: keyof DatabaseWithoutInternals },
  CompositeTypeName extends (PublicCompositeTypeNameOrOptions extends {
    schema: keyof DatabaseWithoutInternals
  }
    ? keyof DatabaseWithoutInternals[PublicCompositeTypeNameOrOptions["schema"]]["CompositeTypes"]
    : never) = never,
> = PublicCompositeTypeNameOrOptions extends {
  schema: keyof DatabaseWithoutInternals
}
  ? DatabaseWithoutInternals[PublicCompositeTypeNameOrOptions["schema"]]["CompositeTypes"][CompositeTypeName]
  : PublicCompositeTypeNameOrOptions extends keyof DefaultSchema["CompositeTypes"]
    ? DefaultSchema["CompositeTypes"][PublicCompositeTypeNameOrOptions]
    : never

export const Constants = {
  public: {
    Enums: {},
  },
} as const
