import com.google.gson.*;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableModel;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;

public final class PhishGuard extends JFrame {
    private final Path root;
    private final JTextArea input = area(true);
    private final JLabel selected = new JLabel("No file selected — paste text below");
    private final JLabel verdict = new JLabel("Ready for analysis");
    private final JLabel status = new JLabel("Local analysis • No links opened");
    private final JCheckBox ml = new JCheckBox("Experimental ML", true);
    private final JButton analyze = new JButton("Analyze"), choose = new JButton("Import .eml"), clear = new JButton("Clear"), export = new JButton("Export JSON");
    private final LinkedHashMap<String,JTextArea> panels = new LinkedHashMap<>();
    private static final Color BG=new Color(15,23,42), CARD=new Color(30,41,59), TEXT=new Color(226,232,240), MUTED=new Color(148,163,184), ACCENT=new Color(96,165,250);
    private final JPanel pages=new JPanel(new CardLayout());
    private final JProgressBar progress=new JProgressBar();
    private final JLabel counts=new JLabel("No report yet");
    private final LinkedHashMap<String,DefaultTableModel> tables=new LinkedHashMap<>();
    private Path file;
    private String report;
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();
    private static JTextArea area(boolean editable){var a=new JTextArea(); a.setEditable(editable); a.setLineWrap(true); a.setWrapStyleWord(true); a.setFont(new Font(Font.SANS_SERIF,Font.PLAIN,14)); a.setBackground(CARD); a.setForeground(TEXT); a.setCaretColor(TEXT); a.setBorder(new EmptyBorder(12,12,12,12)); return a;}
    PhishGuard(Path root){
        super("PhishGuard | Email Security Analyzer"); this.root=root;
        setDefaultCloseOperation(EXIT_ON_CLOSE); setMinimumSize(new Dimension(950,600)); setSize(1280,800); setLocationRelativeTo(null);
        var base=new JPanel(new BorderLayout(12,12)); base.setBorder(new EmptyBorder(18,18,18,18)); setContentPane(base);
        var header=new JPanel(new BorderLayout()); var title=new JLabel("PhishGuard  /  Email security analyzer"); title.setFont(new Font(Font.SANS_SERIF,Font.BOLD,24)); header.add(title,BorderLayout.NORTH); header.add(new JLabel("LOCAL SECURITY WORKSPACE  /  Offline evidence review • Authentication is not verified"),BorderLayout.SOUTH); base.add(header,BorderLayout.NORTH);
        var left=new JPanel(new BorderLayout(8,8)); var controls=new JPanel(new FlowLayout(FlowLayout.LEFT)); controls.add(choose); controls.add(clear); left.add(controls,BorderLayout.NORTH);
        var editor=new JPanel(new BorderLayout(4,4)); editor.add(selected,BorderLayout.NORTH); editor.add(new JScrollPane(input)); left.add(editor);
        var actions=new JPanel(new FlowLayout(FlowLayout.LEFT)); actions.add(ml); actions.add(analyze); left.add(actions,BorderLayout.SOUTH);
        var right=new JPanel(new BorderLayout(12,12));
        var summary=new JPanel(new GridLayout(2,1,4,4)); summary.setBackground(CARD); summary.setBorder(new EmptyBorder(16,16,16,16)); verdict.setFont(new Font(Font.SANS_SERIF,Font.BOLD,22)); summary.add(verdict); summary.add(counts); right.add(summary,BorderLayout.NORTH);
        var nav=new JPanel(); nav.setLayout(new BoxLayout(nav,BoxLayout.Y_AXIS));
        var group=new ButtonGroup();
        for(String name:new String[]{"Overview","Findings","Sender","URLs","Attachments","ML","JSON"}){
            var button=new JToggleButton(name); button.setAlignmentX(Component.LEFT_ALIGNMENT); button.setMaximumSize(new Dimension(125,40)); group.add(button); nav.add(button); nav.add(Box.createVerticalStrut(5)); button.addActionListener(e->((CardLayout)pages.getLayout()).show(pages,name)); if(name.equals("Overview"))button.setSelected(true);
            if(name.equals("Overview")||name.equals("JSON")){var area=area(false); if(name.equals("JSON"))area.setFont(new Font(Font.MONOSPACED,Font.PLAIN,12)); panels.put(name,area); pages.add(new JScrollPane(area),name);}
            else {var model=new DefaultTableModel(new String[]{"Field / indicator","Value / explanation"},0){public boolean isCellEditable(int r,int c){return false;}}; tables.put(name,model); var table=new JTable(model); table.setRowHeight(30); table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF); table.getColumnModel().getColumn(0).setPreferredWidth(230); table.getColumnModel().getColumn(1).setPreferredWidth(620); table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION); pages.add(new JScrollPane(table),name);}
        }
        var results=new JPanel(new BorderLayout(10,0)); results.add(nav,BorderLayout.WEST); results.add(pages); right.add(results); right.add(export,BorderLayout.SOUTH);
        var split=new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,left,right); split.setResizeWeight(.32); base.add(split); var footer=new JPanel(new BorderLayout(10,0)); footer.add(status); progress.setPreferredSize(new Dimension(140,12)); progress.setVisible(false); footer.add(progress,BorderLayout.EAST); base.add(footer,BorderLayout.SOUTH); export.setEnabled(false);
        input.setToolTipText("Paste the email body here, or import an .eml file for header and attachment analysis."); analyze.setBackground(new Color(37,99,235)); analyze.setForeground(Color.WHITE);
        choose.addActionListener(e->{var c=new JFileChooser(); c.setFileFilter(new FileNameExtensionFilter("Email files (*.eml)","eml")); if(c.showOpenDialog(this)==JFileChooser.APPROVE_OPTION){file=c.getSelectedFile().toPath(); selected.setText("Imported: "+file.getFileName()); input.setText(""); input.setEditable(false); reset();}});
        clear.addActionListener(e->{file=null; input.setEditable(true); input.setText(""); selected.setText("No file selected — paste text below"); reset();});
        analyze.addActionListener(e->start()); export.addActionListener(e->save());
    }
    private void reset(){report=null; export.setEnabled(false); verdict.setText("Ready for analysis"); verdict.setForeground(UIManager.getColor("Label.foreground")); panels.values().forEach(a->a.setText("")); tables.values().forEach(t->t.setRowCount(0)); counts.setText("No report yet"); status.setText("Local analysis • No links opened");}
    private void busy(boolean b){progress.setVisible(b); progress.setIndeterminate(b);analyze.setEnabled(!b);choose.setEnabled(!b);clear.setEnabled(!b);ml.setEnabled(!b);input.setEditable(!b&&file==null);export.setEnabled(!b&&report!=null);}
    private void start(){String text=input.getText(); Path chosen=file; boolean enabled=ml.isSelected(); if(chosen==null&&text.isBlank()){status.setText("Paste email text or import an .eml file.");return;} reset();busy(true);status.setText("Analyzing locally…");
        new SwingWorker<String,Void>(){protected String doInBackground()throws Exception{return Backend.run(root,text,chosen,enabled);} protected void done(){try{showReport(get());status.setText("Analysis complete • Results are not a safety guarantee");}catch(Exception e){reset();status.setText("Analysis failed. Check input and Python environment.");}finally{busy(false);}}}.execute();}
    private static String value(JsonObject o,String key){var v=o.get(key);return v==null||v.isJsonNull()?"Not available":v.isJsonPrimitive()?v.getAsString():GSON.toJson(v);}
    private void put(String tab,String text){var a=panels.get(tab);a.setText(text);a.setCaretPosition(0);}
    private void showReport(String raw){JsonObject o=JsonParser.parseString(raw).getAsJsonObject();if(o.has("error")||!o.has("schema_version")||o.get("schema_version").getAsInt()!=3||!o.has("assessment"))throw new IllegalArgumentException("Invalid report");String a=value(o,"assessment"); verdict.setText(a.replace('_',' '));verdict.setForeground(switch(a){case "HIGH_CONCERN"->new Color(248,113,113);case "REVIEW_REQUIRED"->new Color(251,191,36);default->ACCENT;});
        counts.setText(o.getAsJsonArray("findings").size()+" findings  •  "+value(o.getAsJsonObject("urls"),"unique_destinations")+" unique destinations  •  "+value(o,"format"));
        put("Overview",value(o,"assessment_reason")+"\n\nRECOMMENDED ACTION\n"+value(o,"recommendation")+"\n\nLIMITATIONS\n"+lines(o.getAsJsonArray("limitations"))+"\nWARNINGS\n"+lines(o.getAsJsonArray("warnings")));
        var findings=tables.get("Findings"); for(JsonElement element:o.getAsJsonArray("findings")){var f=element.getAsJsonObject();findings.addRow(new Object[]{value(f,"severity").toUpperCase()+" | "+value(f,"code"),value(f,"detail")});} if(findings.getRowCount()==0)findings.addRow(new Object[]{"No indicators reported","This does not establish safety."});
        flatten(tables.get("Sender"),"",o.get("sender")); flatten(tables.get("URLs"),"",o.get("urls")); flatten(tables.get("Attachments"),"",o.get("attachments")); flatten(tables.get("ML"),"",o.get("content_analysis")); put("JSON",raw);report=raw;
    }
    private static String lines(JsonArray array){var text=new StringBuilder(); for(var item:array)text.append("• ").append(item.getAsString()).append('\n');return text.length()==0?"None reported\n":text.toString();}
    private static void flatten(DefaultTableModel model,String path,JsonElement e){
        if(e==null||e.isJsonNull()){model.addRow(new Object[]{path,"Not available"});return;}
        if(e.isJsonObject()){for(var entry:e.getAsJsonObject().entrySet())flatten(model,path.isEmpty()?entry.getKey():path+" / "+entry.getKey(),entry.getValue());}
        else if(e.isJsonArray()){var a=e.getAsJsonArray();if(a.size()==0)model.addRow(new Object[]{path,"None reported"});else for(int i=0;i<a.size();i++)flatten(model,path+" ["+(i+1)+"]",a.get(i));}
        else model.addRow(new Object[]{path,e.getAsString()});
    }
    private void save(){if(report==null)return;var c=new JFileChooser();c.setSelectedFile(new java.io.File("phishguard-report.json"));if(c.showSaveDialog(this)!=JFileChooser.APPROVE_OPTION)return;Path p=c.getSelectedFile().toPath();if(JOptionPane.showConfirmDialog(this,"Reports may contain private subject lines and filenames. Save locally?", "Privacy",JOptionPane.YES_NO_OPTION)!=JOptionPane.YES_OPTION)return;if(Files.exists(p)&&JOptionPane.showConfirmDialog(this,"Overwrite existing file?","Confirm",JOptionPane.YES_NO_OPTION)!=JOptionPane.YES_OPTION)return;try{Files.writeString(p,report,StandardCharsets.UTF_8);status.setText("Report exported locally.");}catch(Exception e){status.setText("Unable to save report.");}}
    public static void main(String[] args){Path root=Path.of(args.length==0?".":args[0]).toAbsolutePath().normalize();SwingUtilities.invokeLater(()->{try{UIManager.setLookAndFeel(UIManager.getCrossPlatformLookAndFeelClassName()); for(String key:new String[]{"Panel.background","Viewport.background","ScrollPane.background","CheckBox.background","Label.background"})UIManager.put(key,BG); for(String key:new String[]{"Label.foreground","CheckBox.foreground","Button.foreground","ToggleButton.foreground","Table.foreground","TableHeader.foreground","TextArea.foreground"})UIManager.put(key,TEXT); for(String key:new String[]{"Button.background","ToggleButton.background","Table.background","TableHeader.background","TextArea.background"})UIManager.put(key,CARD); UIManager.put("Table.selectionBackground",new Color(37,99,235)); UIManager.put("Table.selectionForeground",Color.WHITE); UIManager.put("Table.gridColor",BG); UIManager.put("ToggleButton.select",new Color(37,99,235));}catch(Exception ignored){}new PhishGuard(root).setVisible(true);});}
}
